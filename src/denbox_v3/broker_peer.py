"""Peer credential checks for the root admin broker socket.

The broker accepts local Unix-socket connections only from root and from the
configured workstation owner account. Caller assertions carried inside a
request never influence peer authorization, and socket group membership is
only reachability: owner-account shells share the owner UID and inherit the
owner service's supplementary groups, so they can also pass this UID check.
Privileged mutations therefore require independent root-owned policy or
root-minted grants enforced by broker_policy, never the peer UID or group.
"""

from __future__ import annotations

import os
import pwd
import socket
import struct
import sys
from dataclasses import dataclass
from typing import Any

DEFAULT_OWNER_USER = "owner"
_PEERCRED_SIZE = struct.calcsize("3i")
_DARWIN_LOCAL_PEERCRED = 0x001
_DARWIN_XUCRED_SIZE = 76
_DARWIN_SOL_LOCAL = 0


class PeerIdentityError(OSError):
    pass


@dataclass(frozen=True)
class PeerIdentity:
    uid: int
    gid: int
    pid: int | None = None

    def as_dict(self) -> dict[str, int | None]:
        return {"uid": self.uid, "gid": self.gid, "pid": self.pid}


def owner_uid() -> int | None:
    override = os.environ.get("DENBOX_OWNER_UID")
    if override is not None:
        if not override.isdigit():
            raise PeerIdentityError("DENBOX_OWNER_UID must be a numeric uid")
        return int(override)
    user = os.environ.get("DENBOX_OWNER_USER") or DEFAULT_OWNER_USER
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return None


def allowed_peer_uids() -> frozenset[int]:
    allowed = {0}
    try:
        resolved = owner_uid()
    except PeerIdentityError:
        resolved = None
    if resolved is not None and resolved >= 0:
        allowed.add(resolved)
    return frozenset(allowed)


def peer_identity(writer: Any) -> PeerIdentity:
    try:
        transport_socket = writer.get_extra_info("socket")
    except Exception as error:  # noqa: BLE001 - fail closed on any transport problem
        raise PeerIdentityError("socket peer identity is unavailable") from error
    if transport_socket is None:
        raise PeerIdentityError("socket peer identity is unavailable")
    peercred_option = getattr(socket, "SO_PEERCRED", None)
    if peercred_option is not None:
        try:
            raw = transport_socket.getsockopt(socket.SOL_SOCKET, peercred_option, _PEERCRED_SIZE)
            pid, uid, gid = struct.unpack("3i", raw)
        except (OSError, AttributeError, struct.error, ValueError) as error:
            raise PeerIdentityError("socket peer credentials could not be read") from error
        if uid < 0 or gid < 0:
            raise PeerIdentityError("socket peer credentials are invalid")
        return PeerIdentity(uid=int(uid), gid=int(gid), pid=int(pid) if pid >= 0 else None)
    for candidate in (transport_socket, getattr(transport_socket, "_sock", None)):
        getpeereid = getattr(candidate, "getpeereid", None)
        if callable(getpeereid):
            try:
                uid, gid = getpeereid()
            except OSError as error:
                raise PeerIdentityError("socket peer credentials could not be read") from error
            if int(uid) < 0 or int(gid) < 0:
                raise PeerIdentityError("socket peer credentials are invalid")
            return PeerIdentity(uid=int(uid), gid=int(gid), pid=None)
    if sys.platform == "darwin":
        try:
            raw = transport_socket.getsockopt(
                _DARWIN_SOL_LOCAL,
                _DARWIN_LOCAL_PEERCRED,
                _DARWIN_XUCRED_SIZE,
            )
            uid = struct.unpack_from("I", raw, 4)[0]
            ngroups = struct.unpack_from("h", raw, 8)[0]
            gid = struct.unpack_from("I", raw, 12)[0] if ngroups > 0 else 0
        except (OSError, AttributeError, struct.error, ValueError) as error:
            raise PeerIdentityError("socket peer credentials could not be read") from error
        if uid > 0x7FFFFFFF or gid > 0x7FFFFFFF:
            raise PeerIdentityError("socket peer credentials are invalid")
        return PeerIdentity(uid=int(uid), gid=int(gid), pid=None)
    raise PeerIdentityError("socket peer identity is unsupported on this platform")


def peer_is_authorized(
    identity: PeerIdentity,
    allowed: frozenset[int] | None = None,
) -> bool:
    allowed_uids = allowed_peer_uids() if allowed is None else allowed
    return identity.uid in allowed_uids
