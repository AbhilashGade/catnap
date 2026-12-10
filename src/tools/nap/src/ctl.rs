//! Commands that talk to the control plane: `nap login`, `nap whoami`,
//! `nap control`, `nap svc` and `nap rel`.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use catnap_types::Paths;
use clap::{Args, Subcommand};
use control::api::{Client, ClientConfig, Request, Response};
use control::state::{Health, Port, Restart, ServiceSpec};

#[derive(Args)]
pub struct LoginArgs {
    /// Directory from `nap mesh issue-user` (user.crt.pem, user.key.pem, ca.crt.pem)
    #[arg(long)]
    cert_dir: PathBuf,
    /// Control node address, HOST[:PORT] (repeatable; port 7443 by default)
    #[arg(long = "control", required = true, value_name = "HOST[:PORT]")]
    control: Vec<String>,
}

#[derive(Subcommand)]
pub enum ControlCmd {
    /// The control node's view: leader, decided and applied log positions
    Status,
}

#[derive(Subcommand)]
pub enum SvcCmd {
    /// Create or update a service (from flags, or a JSON spec with -f)
    Deploy(Box<DeployArgs>),
    /// Services you may see
    Ls,
    /// Delete a service
    Rm { name: String },
    /// Change a service's replica count
    Scale { name: String, replicas: u32 },
}

#[derive(Args)]
pub struct DeployArgs {
    /// JSON service spec; flags below are ignored when given
    #[arg(short = 'f', long)]
    file: Option<PathBuf>,
    /// NAMESPACE/NAME
    #[arg(long)]
    name: Option<String>,
    /// Root filesystem name under each node's ~/.catnap/rootfs
    #[arg(long)]
    image: Option<String>,
    #[arg(long, default_value_t = 1)]
    replicas: u32,
    /// Node tag selector replicas may run on (repeatable; any matches)
    #[arg(long, value_name = "SELECTOR")]
    placement: Vec<String>,
    #[arg(long, default_value_t = 1)]
    cpus: u8,
    #[arg(long, default_value_t = 512)]
    memory: u32,
    #[arg(long)]
    hypervisor: Option<String>,
    /// Restart policy: always, on-failure or never
    #[arg(long, default_value = "always")]
    restart: String,
    /// Named port, NAME=PORT[/udp] (repeatable)
    #[arg(long = "port", value_name = "NAME=PORT")]
    ports: Vec<String>,
    /// Health check port (TCP connect, or HTTP with --health-path)
    #[arg(long)]
    health_port: Option<u16>,
    #[arg(long, requires = "health_port")]
    health_path: Option<String>,
    /// Restrict outbound traffic (repeatable), as `nap run --allow`
    #[arg(long, value_name = "DEST")]
    allow: Vec<String>,
    #[arg(long, conflicts_with = "allow")]
    no_egress: bool,
    #[arg(short, long, value_name = "KEY=VALUE")]
    env: Vec<String>,
    #[arg(last = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
pub enum RelCmd {
    /// Write relationships: OBJECT#RELATION@SUBJECT
    Add {
        #[arg(required = true)]
        tuples: Vec<String>,
    },
    /// Delete relationships
    Rm {
        #[arg(required = true)]
        tuples: Vec<String>,
    },
    /// Relationships you may manage, optionally about one object
    Ls { object: Option<String> },
    /// Whether SUBJECT (default: you) has PERMISSION on OBJECT
    Check {
        object: String,
        permission: String,
        subject: Option<String>,
    },
}

fn config_path(paths: &Paths) -> PathBuf {
    paths.root().join("control").join("config.json")
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

fn call(paths: &Paths, req: Request) -> Result<Response> {
    let config = ClientConfig::load(&config_path(paths))?;
    runtime()?.block_on(async {
        let mut client = Client::connect(&config).await?;
        client.call(&req).await
    })
}

fn message(resp: Response) -> Result<()> {
    match resp {
        Response::Ok { message } => {
            println!("{message}");
            Ok(())
        }
        _ => bail!("unexpected response from the control plane"),
    }
}

pub fn login(paths: &Paths, a: LoginArgs) -> Result<()> {
    let dir = paths.root().join("control");
    std::fs::create_dir_all(&dir)?;
    let copy = |name: &str| -> Result<PathBuf> {
        let to = dir.join(name);
        std::fs::copy(a.cert_dir.join(name), &to).with_context(|| format!("copying {name}"))?;
        Ok(to)
    };
    let key = copy("user.key.pem")?;
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let config = ClientConfig {
        endpoints: a
            .control
            .iter()
            .map(|c| {
                if c.contains(':') {
                    c.clone()
                } else {
                    format!("{c}:7443")
                }
            })
            .collect(),
        ca: copy("ca.crt.pem")?,
        cert: copy("user.crt.pem")?,
        key,
    };
    catnet::mesh::identity::write_json(&config_path(paths), &config, false)?;
    whoami(paths)
}

pub fn whoami(paths: &Paths) -> Result<()> {
    let Response::Whoami { subject, admin } = call(paths, Request::Whoami)? else {
        bail!("unexpected response from the control plane");
    };
    println!("{subject}{}", if admin { " (administrator)" } else { "" });
    Ok(())
}

pub fn control(paths: &Paths, cmd: ControlCmd) -> Result<()> {
    let ControlCmd::Status = cmd;
    let Response::Status {
        me,
        leader,
        decided,
        applied,
    } = call(paths, Request::Status)?
    else {
        bail!("unexpected response from the control plane");
    };
    let leader = leader.map_or_else(|| "none".to_string(), |l| format!("slot {l}"));
    println!("answered by slot {me}; leader {leader}; decided {decided}; applied {applied}");
    Ok(())
}

fn spec_from_args(a: DeployArgs) -> Result<ServiceSpec> {
    if let Some(file) = &a.file {
        let text =
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        return Ok(serde_json::from_str(&text)?);
    }
    let (Some(name), Some(image)) = (a.name, a.image) else {
        bail!("give --name and --image, or a spec with -f");
    };
    let restart = match a.restart.as_str() {
        "always" => Restart::Always,
        "on-failure" => Restart::OnFailure,
        "never" => Restart::Never,
        other => bail!("unknown restart policy {other:?}"),
    };
    let ports = a
        .ports
        .iter()
        .map(|p| {
            let (name, rest) = p.split_once('=').context("--port is NAME=PORT[/udp]")?;
            let (port, proto) = rest.split_once('/').unwrap_or((rest, "tcp"));
            Ok(Port {
                name: name.into(),
                port: port.parse().context("bad port number")?,
                proto: proto.into(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let egress = if a.no_egress {
        catnap_types::net::Egress::Off
    } else if a.allow.is_empty() {
        catnap_types::net::Egress::Open
    } else {
        catnap_types::net::Egress::Restricted
    };
    Ok(ServiceSpec {
        name,
        image,
        command: a.command,
        env: a.env,
        hypervisor: a.hypervisor,
        cpus: a.cpus,
        memory_mib: a.memory,
        replicas: a.replicas,
        placement: a.placement,
        restart,
        ports,
        health: a.health_port.map(|port| Health {
            port,
            path: a.health_path,
            interval_secs: 5,
        }),
        egress,
        allow: a.allow,
    })
}

pub fn svc(paths: &Paths, cmd: SvcCmd) -> Result<()> {
    match cmd {
        SvcCmd::Deploy(a) => {
            let spec = spec_from_args(*a)?;
            spec.validate()?;
            message(call(paths, Request::Deploy { spec })?)
        }
        SvcCmd::Rm { name } => message(call(paths, Request::Delete { name })?),
        SvcCmd::Scale { name, replicas } => {
            message(call(paths, Request::Scale { name, replicas })?)
        }
        SvcCmd::Ls => {
            let Response::Services { services } = call(paths, Request::Services)? else {
                bail!("unexpected response from the control plane");
            };
            println!(
                "{:<30} {:<16} {:>8} {:<24} COMMAND",
                "SERVICE", "IMAGE", "REPLICAS", "PLACEMENT"
            );
            for s in services {
                let sp = s.spec;
                let placement = if sp.placement.is_empty() {
                    "*".into()
                } else {
                    sp.placement.join(" ")
                };
                println!(
                    "{:<30} {:<16} {:>8} {:<24} {}",
                    sp.name,
                    sp.image,
                    sp.replicas,
                    placement,
                    sp.command.join(" ")
                );
            }
            Ok(())
        }
    }
}

pub fn rel(paths: &Paths, cmd: RelCmd) -> Result<()> {
    match cmd {
        RelCmd::Add { tuples } => message(call(
            paths,
            Request::Write {
                add: tuples,
                remove: Vec::new(),
            },
        )?),
        RelCmd::Rm { tuples } => message(call(
            paths,
            Request::Write {
                add: Vec::new(),
                remove: tuples,
            },
        )?),
        RelCmd::Ls { object } => {
            let Response::Relations { tuples } = call(paths, Request::Relations { object })? else {
                bail!("unexpected response from the control plane");
            };
            for t in tuples {
                println!("{t}");
            }
            Ok(())
        }
        RelCmd::Check {
            object,
            permission,
            subject,
        } => {
            let Response::Check { allowed } = call(
                paths,
                Request::Check {
                    object,
                    permission,
                    subject,
                },
            )?
            else {
                bail!("unexpected response from the control plane");
            };
            println!("{}", if allowed { "allowed" } else { "denied" });
            if !allowed {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}
