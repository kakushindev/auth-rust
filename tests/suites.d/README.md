# Gate groups

`scripts/full-gate.sh` runs one group per `*.env` file here, in name order,
each on fresh stacks: `NN-<name>.env` holds the `tests/api/run.sh`
environment, one `NAME=value` per line (the value may contain spaces). A
stream adds its group as a new file instead of editing the gate script.
