# Mutation Testing Results

| File | Tested | Killed | Survived | Kill Rate |
| --- | ---: | ---: | ---: | ---: |
| `trustlayer/mbd.py` | 85 | 85 | 0 | 100.0% |
| `trustlayer/authority.py` | 34 | 32 | 2 | 94.1% |
| **Total** | **119** | **117** | **2** | **98.3%** |

## Surviving Mutants

### `trustlayer/mbd.py`

No surviving mutants.

### `trustlayer/authority.py` (2 surviving, both equivalent mutants)

- `trustlayer/authority.py:95`: flip `False` -> `True` (equivalent: `_check_evidence` is private and `report()` ignores the second tuple element whenever `problem` is `None`)
  - **Status:** By design. Equivalent mutant; cannot change observable behaviour.
- `trustlayer/authority.py:97`: flip `False` -> `True` (equivalent: `_reject` is private; the two calls using the default `provably_false` pass `reporter=None`, which short-circuits the `if provably_false and reporter` check at line 102)
  - **Status:** By design. Equivalent mutant; cannot change observable behaviour.

