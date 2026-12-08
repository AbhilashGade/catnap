# Benchmarks

Benchmark JSON files in this directory record the exact host, corpus, method,
and counters behind numbers quoted in project documentation.

To reproduce the catnap-index benchmark:

```sh
cargo run --release -p catnap-index --example bench -- \
  --root /private/var/folders/q8/x59s4mg56fn66zk7pj8mg6qm0000gn/T/opencode/catnap-bench \
  --gen --threads 1 --json docs/benchmarks/catnap-index-local.json
```

Use an empty benchmark directory. Do not point `--gen` at a directory containing
other work. The default corpus has 1,242 files and can require substantial time
and memory to generate and index.

Numbers from different CPU architectures, scan thread counts, filesystems, or
rclone configurations are not directly comparable. In particular, local macOS
results do not establish the 200 ms save-to-search goal for a one-vCPU Linux
guest; large workbooks are expected to exceed that goal even in the original
Linux measurements.
