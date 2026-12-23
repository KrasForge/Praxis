# Praxis under Laplace

[Laplace](https://github.com/KrasForge/Laplace) is a kernel that runs real programs as a cluster
on a simulated clock, network and disk. A run is a function of its seed. Here the programs are:

| Node | Program |
| --- | --- |
| 1 | `host.py`: the real host with its journal and canonical directories on a disk that loses what was not synced |
| 2, 3 | `worker.py`: the real lease worker, with an executor that takes longer than a lease |
| 4 | `reader.py`: the client SDK, following every event |

The faults are lost, late and doubled messages, partitions, slow and paused nodes, killed
programs and power losses. The rules, checked on the canonical directories and the journal:

- a task is published at most once, and its output is there when it is `completed`;
- only the newest generation has its result accepted;
- the reader sees each event once and in order, and its list equals the journal;
- SQLite passes `integrity_check` after every start, and all work ends up published.

```sh
LAPLACE=~/Laplace QEMU_ACCEL=kvm python3 laplace/sweep.py --seeds 1-40
LAPLACE=~/Laplace QEMU_ACCEL=kvm python3 laplace/sweep.py --seeds 1-24 --bug names
```

It needs a Laplace tree with a built kernel, QEMU, and `/usr/bin/python3` with `sqlite3`; 3.14
was used. `--bug` plants a known bug, and then a sweep that finds nothing is the failure:
`fence` takes late results, `names` does not sync directories, `sync` turns off SQLite's.

Not covered: the Bubblewrap sandbox, TLS and Uvicorn. The simulated machine has no user
namespaces, and `tests/asgi_server.py` serves the host here.
