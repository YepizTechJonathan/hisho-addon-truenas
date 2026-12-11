"""TrueNAS add-on: the change tools (NFS share, a network card's address) with Hisho's admin key only. No real TrueNAS."""
from __future__ import annotations

import pytest

from hisho import addons


class Nas:
    """Just enough of TrueNAS's change methods; every call is recorded with the key it came in on."""

    def __init__(self):
        self.calls, self.keys = [], {"RO": "hisho-test-box", "ADMIN": "hisho-test-box-manage"}
        self.cards = [{"id": "ens18", "name": "ens18", "ipv4_dhcp": False,
                       "aliases": [{"type": "INET", "address": "192.0.2.21", "netmask": 24}], "state": {"aliases": []}},
                      {"id": "ens19", "name": "ens19", "ipv4_dhcp": True, "aliases": [], "state": {"aliases": []}}]
        self.shares, self.nfs = [], {"id": 7, "service": "nfs", "state": "STOPPED", "enable": False}
        self.protocols = ["NFSV3"]
        self.waiting, self.drop_on_commit = False, False
        self.jobs, self.waited = [], []

    def ws(self, host, port, fingerprint, timeout=15):
        return Conn(self)


class Conn:
    def __init__(self, nas):
        self.nas, self.who, self.out = nas, None, []

    def send_text(self, text):
        import json
        req = json.loads(text)
        m, p = req["method"], req["params"]
        self.nas.calls.append((self.who, m, p))
        n = self.nas
        if m == "auth.login_with_api_key":
            self.who = n.keys.get(p[0])
            r = self.who is not None
        elif m == "interface.query":
            r = n.cards
        elif m == "interface.update":
            [c] = [c for c in n.cards if c["id"] == p[0]]
            c.update(p[1])
            r = c
        elif m == "interface.checkin_waiting":
            r = 59 if n.waiting else None
        elif m == "interface.commit" and n.drop_on_commit:
            n.waiting = True
            raise ConnectionResetError("TrueNAS restarted its network")
        elif m in ("interface.commit", "interface.checkin", "service.update", "service.control", "nfs.update"):
            if m == "interface.commit":
                n.waiting = True
            if m == "interface.checkin":
                n.waiting = False
            if m == "service.control":
                n.nfs["state"] = "RUNNING"
                n.jobs.append(41)
                r = 41
            if m == "service.update":
                n.nfs["enable"] = p[1]["enable"]
            if m == "nfs.update":
                n.protocols = p[0]["protocols"]
            r = r if m == "service.control" else True
        elif m == "core.job_wait":
            n.waited.append(p[0])
            r = None
        elif m == "service.query":
            r = [n.nfs]
        elif m == "nfs.config":
            r = {"protocols": n.protocols}
        elif m == "sharing.nfs.query":
            r = [s for s in n.shares if not p or all(s.get(f) == v for f, _, v in p[0])]
        elif m == "sharing.nfs.create":
            n.shares.append({"id": len(n.shares) + 1, **p[0]})
            r = n.shares[-1]
        elif m == "sharing.nfs.update":
            [s] = [s for s in n.shares if s["id"] == p[0]]
            s.update(p[1])
            r = s
        elif m in ("user.query", "group.query"):
            r = [{"id": 1}] if p[0][0][2] in ("yepizj", "media") else []
        else:
            raise AssertionError(m)
        self.out.append({"jsonrpc": "2.0", "id": req["id"], "result": r})

    def recv_text(self):
        import json
        return json.dumps(self.out.pop(0))

    def close(self):
        pass


class Ctx:
    def secret(self, name):
        return {"TRUENAS_RO": "RO", "TRUENAS_ADMIN": "ADMIN"}[name]


ENTRY = {"url": "192.0.2.21", "fingerprint": "AB:CD", "api_key": "TRUENAS_RO", "manage_key": "TRUENAS_ADMIN"}


@pytest.fixture
def nas(monkeypatch, addon):
    mod = addons.provider(addon)
    fake = Nas()
    monkeypatch.setattr(mod, "_WS", fake.ws)
    return mod, fake


def test_tools_are_declared_and_writes_marked(addon):
    tools = addon.manifest["assistant_tools"]
    assert {k: v["write"] for k, v in tools.items()} == {"nas_network": False, "nas_address": True, "nfs_share": True}


def test_nfs_share_only_to_the_given_network_turns_nfs_on_and_uses_the_admin_key(nas):
    mod, fake = nas
    args = {"path": "/mnt/Potter/data/", "networks": "10.55.0.0/24", "mapall_user": "yepizj", "mapall_group": "media"}
    out = mod.tool_nfs_share({"truenas": ENTRY}, Ctx(), args)
    assert out["ok"] and "10.55.0.0/24 only" in out["message"]
    assert fake.shares == [{"id": 1, "path": "/mnt/Potter/data", "networks": ["10.55.0.0/24"], "hosts": [],
                            "mapall_user": "yepizj", "ro": False, "comment": "Hisho: private link", "enabled": True,
                            "mapall_group": "media"}]
    assert fake.nfs == {"id": 7, "service": "nfs", "state": "RUNNING", "enable": True} and "NFSV4" in fake.protocols
    assert fake.waited == fake.jobs == [41]                         # the restart finished before the tool returned
    assert {who for who, m, _ in fake.calls if m != "auth.login_with_api_key"} == {"hisho-test-box-manage"}
    again = mod.tool_nfs_share({"truenas": ENTRY}, Ctx(), {**args, "read_only": True})
    assert "Updated" in again["message"] and len(fake.shares) == 1 and fake.shares[0]["ro"] is True


@pytest.mark.parametrize("networks", ["", "0.0.0.0/0", "everyone"])
def test_nfs_share_never_to_everyone(nas, networks):
    mod, fake = nas
    with pytest.raises(mod.TrueNASError):
        mod.tool_nfs_share({"truenas": ENTRY}, Ctx(), {"path": "/mnt/Potter/data", "networks": networks,
                                                       "mapall_user": "yepizj"})
    assert not fake.shares


def test_address_goes_on_the_new_card_with_truenas_rollback_and_never_on_hishos_own(nas):
    mod, fake = nas
    out = mod.tool_nas_address({"truenas": ENTRY}, Ctx(), {"interface": "ens19", "address": "10.55.0.21/24"})
    assert out["ok"]
    assert fake.cards[1]["aliases"] == [{"type": "INET", "address": "10.55.0.21", "netmask": 24}]
    assert fake.cards[1]["ipv4_dhcp"] is False
    methods = [m for _, m, _ in fake.calls]
    assert methods.index("interface.commit") < methods.index("interface.checkin")
    assert ("hisho-test-box-manage", "interface.commit", [{"rollback": True, "checkin_timeout": 240}]) in fake.calls
    with pytest.raises(mod.TrueNASError, match="Hisho won't change it"):
        mod.tool_nas_address({"truenas": ENTRY}, Ctx(), {"interface": "ens18", "address": "10.55.0.22/24"})
    assert "already has" in mod.tool_nas_address({"truenas": ENTRY}, Ctx(),
                                                 {"interface": "ens19", "address": "10.55.0.21/24"})["message"]


def test_without_the_admin_key_it_says_to_sign_in_once_and_the_read_key_cannot_change(nas):
    mod, fake = nas
    entry = {k: v for k, v in ENTRY.items() if k != "manage_key"}
    with pytest.raises(mod.TrueNASError, match="Sign in once"):
        mod.tool_nfs_share({"truenas": entry}, Ctx(), {"path": "/mnt/x", "networks": "10.55.0.0/24",
                                                       "mapall_user": "yepizj"})
    s = mod.Session(entry, "RO")
    with pytest.raises(mod.TrueNASError):
        s.call("sharing.nfs.create", {})
    view = mod.tool_nas_network({"truenas": entry}, Ctx(), {})
    assert [c["name"] for c in view["cards"]] == ["ens18", "ens19"] and view["nfs"]["on"] is False


def test_address_is_kept_when_applying_drops_the_connection(nas):
    """TrueNAS restarts its networking on commit: the check-in happens on a new connection, inside its 60 s."""
    mod, fake = nas
    fake.drop_on_commit = True
    out = mod.tool_nas_address({"truenas": ENTRY}, Ctx(), {"interface": "ens19", "address": "10.55.0.21/24"})
    assert out["ok"] and not fake.waiting
    assert [m for _, m, _ in fake.calls].count("interface.checkin") == 1


def test_address_refused_while_another_card_is_dhcp(nas):
    mod, fake = nas
    fake.cards[0]["ipv4_dhcp"] = True
    with pytest.raises(mod.TrueNASError, match="DHCP"):
        mod.tool_nas_address({"truenas": ENTRY}, Ctx(), {"interface": "ens19", "address": "10.55.0.21/24"})
    assert not any(m == "interface.commit" for _, m, _ in fake.calls)
