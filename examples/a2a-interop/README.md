# A2A → AGP interop example

Shows an A2A agent (Agent Card + JSON-RPC 2.0 task delegation) routing every
outbound task through an AGP gateway's pre-flight `/v1/check` before sending
it to a peer agent.

```
A2A agent ──task──► AGP /v1/check ──► allow? ──► A2A peer (JSON-RPC tasks/send)
                    │ deny → block + log
```

## Run

```bash
# terminal 1: aigcp running
cd ../.. && POLICY_PACK=balanced ./bin/server

# terminal 2: create an agent key
DATABASE_URL=aigcp.db ./bin/cli.exe agent create demo gateway:use

# terminal 3: run the interop demo
export AGP_URL=http://127.0.0.1:8080
export AGP_KEY=aigcp_<key from step 2>
python a2a_via_agp.py
```

Expected output: the clean task is allowed and "sent"; the AWS-key task and
the injection task are blocked by AGP before reaching the peer.
