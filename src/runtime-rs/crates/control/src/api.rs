//! The control API: newline-delimited JSON over mutual TLS.
//!
//! Every control node serves it on `control_port`. The caller is whoever
//! the verified client certificate names; a revoked serial is refused at
//! the door. Writes go through Paxos and are authorized when applied (see
//! [`crate::state`]); reads are answered from this replica's applied state
//! and filtered by what the caller may see.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info};

use crate::pki::{self, CONTROL_NAME};
use crate::rebac::{Obj, Tuple};
use crate::replica::Replica;
use crate::state::{Command, Principal, ServiceSpec};
use catnet::mesh::identity::InstanceStatus;

const MAX_LINE: u64 = 4 << 20;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Whoami,
    Status,
    Deploy {
        spec: Box<ServiceSpec>,
    },
    Delete {
        name: String,
    },
    Scale {
        name: String,
        replicas: u32,
    },
    Services,
    /// Add and remove relationship tuples (`object#relation@subject`).
    Write {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    /// Tuples the caller may manage, optionally only about `object`.
    Relations {
        #[serde(default)]
        object: Option<String>,
    },
    /// For node agents: this node's assignments, once more than `since`
    /// entries are applied (waits up to 25 s).
    Assignments {
        #[serde(default)]
        since: u64,
    },
    /// Replicas of the services the caller may view, with what their
    /// nodes report about them.
    Instances {
        #[serde(default)]
        service: Option<String>,
    },
    /// Whether `subject` (default: the caller) has `permission` on `object`.
    Check {
        object: String,
        permission: String,
        #[serde(default)]
        subject: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceView {
    pub spec: ServiceSpec,
    pub version: u64,
}

/// One replica a node should run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assignment {
    /// VM name.
    pub id: String,
    pub spec: ServiceSpec,
    /// The spec's version; a change means restart with the new spec.
    pub version: u64,
}

/// A replica and how it's doing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceView {
    pub id: String,
    pub service: String,
    pub node: String,
    /// From the node's gossip; `None` until it reports.
    pub status: Option<InstanceStatus>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok {
        message: String,
    },
    Whoami {
        subject: String,
        admin: bool,
    },
    Status {
        me: u64,
        leader: Option<u64>,
        decided: u64,
        applied: u64,
    },
    Services {
        services: Vec<ServiceView>,
    },
    Relations {
        tuples: Vec<String>,
    },
    Check {
        allowed: bool,
    },
    Assignments {
        applied: u64,
        items: Vec<Assignment>,
    },
    Instances {
        instances: Vec<InstanceView>,
    },
    Error {
        message: String,
    },
}

/// Decides whether a certificate serial has been revoked.
pub type Revoked = Arc<dyn Fn(u64) -> bool + Send + Sync>;

/// What nodes report about their replicas, by VM name.
pub type Observed =
    Arc<dyn Fn() -> std::collections::HashMap<String, InstanceStatus> + Send + Sync>;

pub struct Server {
    replica: Arc<Replica>,
    revoked: Revoked,
    observed: Observed,
}

impl Server {
    pub async fn start(
        listen: std::net::SocketAddr,
        tls: rustls::ServerConfig,
        replica: Arc<Replica>,
        revoked: Revoked,
        observed: Observed,
    ) -> Result<()> {
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding the control API on {listen}"))?;
        let server = Arc::new(Self {
            replica,
            revoked,
            observed,
        });
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        info!(%listen, "control API listening");
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    continue;
                };
                let (server, acceptor) = (Arc::clone(&server), acceptor.clone());
                tokio::spawn(async move {
                    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(err)) => return debug!(%peer, "control API handshake: {err}"),
                        Err(_) => return,
                    };
                    let who = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(pki::principal);
                    let Some(Ok((principal, serial))) = who else {
                        return debug!(%peer, "control API: unusable client certificate");
                    };
                    if (server.revoked)(serial) {
                        info!(%peer, subject = %principal.subject, serial, "refused a revoked certificate");
                        return;
                    }
                    if let Err(err) = server.session(tls, principal).await {
                        debug!(%peer, "control API session: {err:#}");
                    }
                });
            }
        });
        Ok(())
    }

    async fn session(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin,
        who: Principal,
    ) -> Result<()> {
        let (r, mut w) = tokio::io::split(stream);
        let mut r = BufReader::new(r);
        loop {
            let mut line = String::new();
            let n = (&mut r).take(MAX_LINE).read_line(&mut line).await?;
            if n == 0 {
                return Ok(());
            }
            let response = match serde_json::from_str::<Request>(&line) {
                Ok(req) => self
                    .handle(&who, req)
                    .await
                    .unwrap_or_else(|err| Response::Error {
                        message: format!("{err:#}"),
                    }),
                Err(err) => Response::Error {
                    message: format!("bad request: {err}"),
                },
            };
            let mut out = serde_json::to_vec(&response)?;
            out.push(b'\n');
            w.write_all(&out).await?;
            w.flush().await?;
        }
    }

    async fn handle(&self, who: &Principal, req: Request) -> Result<Response> {
        let r = &self.replica;
        let ok = |message| Ok(Response::Ok { message });
        match req {
            Request::Whoami => Ok(Response::Whoami {
                subject: who.subject.to_string(),
                admin: who.admin,
            }),
            Request::Status => {
                let (leader, decided, applied) = r.status();
                Ok(Response::Status {
                    me: r.me(),
                    leader,
                    decided,
                    applied,
                })
            }
            Request::Deploy { spec } => {
                spec.validate()?;
                ok(r.propose(who.clone(), Command::PutService(spec)).await?)
            }
            Request::Delete { name } => {
                ok(r.propose(who.clone(), Command::DeleteService(name)).await?)
            }
            Request::Scale { name, replicas } => ok(r
                .propose(who.clone(), Command::Scale { name, replicas })
                .await?),
            Request::Write { add, remove } => {
                let parse = |v: Vec<String>| {
                    v.iter()
                        .map(|t| Tuple::parse(t))
                        .collect::<Result<Vec<_>>>()
                };
                let (add, remove) = (parse(add)?, parse(remove)?);
                ok(r.propose(who.clone(), Command::Relations { add, remove })
                    .await?)
            }
            Request::Services => Ok(Response::Services {
                services: r.read(|state, schema| {
                    state
                        .services
                        .values()
                        .filter(|s| {
                            state
                                .allowed(schema, who, &s.spec.object(), "view")
                                .unwrap_or(false)
                        })
                        .map(|s| ServiceView {
                            spec: s.spec.clone(),
                            version: s.version,
                        })
                        .collect()
                }),
            }),
            Request::Relations { object } => {
                let object = object.as_deref().map(Obj::parse).transpose()?;
                Ok(Response::Relations {
                    tuples: r.read(|state, schema| {
                        state
                            .graph
                            .tuples()
                            .filter(|t| object.as_ref().is_none_or(|o| *o == t.object))
                            .filter(|t| {
                                state
                                    .allowed(schema, who, &t.object, "manage")
                                    .unwrap_or(false)
                            })
                            .map(|t| t.to_string())
                            .collect()
                    }),
                })
            }
            Request::Assignments { since } => {
                if who.subject.ty != "node" {
                    bail!("only nodes fetch assignments");
                }
                r.wait_applied(since, Duration::from_secs(25)).await;
                let (applied, items) = r.read(|state, _| {
                    let items = state
                        .instances
                        .iter()
                        .filter(|(_, i)| i.node == who.subject.id)
                        .filter_map(|(id, i)| {
                            let svc = state.services.get(&i.service)?;
                            Some(Assignment {
                                id: id.clone(),
                                spec: svc.spec.clone(),
                                version: svc.version,
                            })
                        })
                        .collect();
                    (state.applied, items)
                });
                Ok(Response::Assignments { applied, items })
            }
            Request::Instances { service } => {
                let observed = (self.observed)();
                Ok(Response::Instances {
                    instances: r.read(|state, schema| {
                        state
                            .instances
                            .iter()
                            .filter(|(_, i)| service.as_ref().is_none_or(|s| *s == i.service))
                            .filter(|(_, i)| {
                                state
                                    .allowed(schema, who, &Obj::new("service", &i.service), "view")
                                    .unwrap_or(false)
                            })
                            .map(|(id, i)| InstanceView {
                                id: id.clone(),
                                service: i.service.clone(),
                                node: i.node.clone(),
                                status: observed.get(id).cloned(),
                            })
                            .collect()
                    }),
                })
            }
            Request::Check {
                object,
                permission,
                subject,
            } => {
                let object = Obj::parse(&object)?;
                let subject = match subject {
                    Some(s) => Obj::parse(&s)?,
                    None => who.subject.clone(),
                };
                let allowed = r.read(|state, schema| -> Result<bool> {
                    // Asking about someone else needs authority over the object.
                    if subject != who.subject && !state.allowed(schema, who, &object, "manage")? {
                        bail!("{} may not inspect access to {object}", who.subject);
                    }
                    let as_subject = Principal {
                        admin: subject == who.subject && who.admin,
                        subject,
                        system: false,
                    };
                    state.allowed(schema, &as_subject, &object, &permission)
                })?;
                Ok(Response::Check { allowed })
            }
        }
    }
}

/// Where `nap` finds the control plane and its credentials
/// (`~/.catnap/control/config.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    /// `host:port` of control nodes, tried in order.
    pub endpoints: Vec<String>,
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        catnet::mesh::identity::read_json(path)
            .with_context(|| format!("not logged in (run `nap login`): {}", path.display()))
    }

    fn tls(&self) -> Result<rustls::ClientConfig> {
        let read = |p: &Path| {
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
        };
        pki::client_config(&read(&self.ca)?, &read(&self.cert)?, &read(&self.key)?)
    }
}

/// A connection to one control node.
pub struct Client {
    stream: BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
}

impl Client {
    /// Connects to the first control node that answers.
    pub async fn connect(config: &ClientConfig) -> Result<Self> {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config.tls()?));
        let name = rustls::pki_types::ServerName::try_from(CONTROL_NAME)?;
        let mut last = None;
        for endpoint in &config.endpoints {
            let attempt = async {
                let tcp = TcpStream::connect(endpoint.as_str()).await?;
                Ok::<_, anyhow::Error>(connector.connect(name.clone(), tcp).await?)
            };
            match tokio::time::timeout(Duration::from_secs(5), attempt).await {
                Ok(Ok(tls)) => {
                    return Ok(Self {
                        stream: BufReader::new(tls),
                    });
                }
                Ok(Err(err)) => last = Some(err.context(endpoint.clone())),
                Err(_) => last = Some(anyhow::anyhow!("{endpoint}: timed out")),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no control endpoints configured")))
    }

    pub async fn call(&mut self, req: &Request) -> Result<Response> {
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        self.stream.get_mut().write_all(&line).await?;
        self.stream.get_mut().flush().await?;
        let mut answer = String::new();
        let n = (&mut self.stream)
            .take(MAX_LINE)
            .read_line(&mut answer)
            .await?;
        if n == 0 {
            bail!("the control node closed the connection (certificate revoked?)");
        }
        match serde_json::from_str(&answer)? {
            Response::Error { message } => bail!("{message}"),
            resp => Ok(resp),
        }
    }
}
