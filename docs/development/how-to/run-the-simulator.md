# How to run the headless simulator

Use `pocket-signer-sim` to exercise the full pairing, payload inspection, signing, and certificate workflow locally without an iPhone.

## 1. Build both binaries from source

From a local checkout (Go 1.27+):

```bash
go build -o ./bin/pocket-signer ./cmd/pocket-signer
go build -o ./bin/pocket-signer-sim ./cmd/pocket-signer-sim
```

## 2. Start the host agent and initialize the simulator

In **Terminal 1**, start the host agent:

```bash
./bin/pocket-signer agent
```

In **Terminal 2**, initialize the simulator state directory (`~/.config/pocket-signer-sim` by default; override with `--state-dir`) and generate a signing key:

```bash
./bin/pocket-signer-sim init
./bin/pocket-signer-sim keygen --algo mldsa87-p384 --label "Sim PQ"
```

## 3. Pair and watch incoming signing requests

In **Terminal 3**, start pairing on the host and copy the printed `pocketsigner://pair?...` URI:

```bash
./bin/pocket-signer pair --name "DryRunHost"
```

In **Terminal 2**, pair the simulator, list paired hosts to get `<host-id>`, and start watching for requests:

```bash
./bin/pocket-signer-sim pair --uri 'pocketsigner://pair?...' --name "DryRunSim"
./bin/pocket-signer-sim hosts
./bin/pocket-signer-sim watch --host <host-id>
```

Pass `--auto-approve` to `watch` for non-interactive local testing, or approve/reject individual requests manually with `poll`, `approve`, and `reject` (run `./bin/pocket-signer-sim --help` for all commands).
