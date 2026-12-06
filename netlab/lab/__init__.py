"""netlab.lab — laboratorio aislado de network namespaces.

Dos modos, una sola topología (``topology.py``):

* **rootless** (por defecto, sin sudo): un supervisor hace ``unshare -rnm`` para
  convertirse en root dentro de un user+net+mount namespace nuevo y construye
  ahí la topología; el laboratorio vive mientras dura la ejecución. Lo usa
  ``netlab run``.
* **persistente** (con sudo): ``netlab lab up`` crea namespaces ``ip netns``
  duraderos para exploración interactiva (p. ej. adjuntar Wireshark o lanzar
  ``ip netns exec lab-analyst ...``).
"""
from __future__ import annotations

from .topology import build_commands, teardown_commands

__all__ = ["build_commands", "teardown_commands"]
