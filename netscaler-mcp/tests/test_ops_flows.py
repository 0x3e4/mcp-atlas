"""1.5.0: feature areas, the extra kinds/bindings, operations tools and nitro_apply against the fake appliance."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys

import pytest

from netscaler_mcp import areas, lb, server


def run(coro):
    return asyncio.run(coro)


# ---- areas -------------------------------------------------------------------------------------------

def test_area_parsing():
    assert areas.parse({}) == (frozenset(), [])
    disabled, unknown = areas.parse({"NETSCALER_DISABLED_AREAS": "vpn, HA ,nope", "NETSCALER_AREAS": ""})
    assert disabled == {"vpn", "ha"} and unknown == ["NETSCALER_DISABLED_AREAS: nope"]
    disabled, _ = areas.parse({"NETSCALER_AREAS": "lb,cs", "NETSCALER_DISABLED_AREAS": "cs"})
    assert "lb" not in disabled and "cs" in disabled and "core" not in disabled and "waf" in disabled
    _, unknown = areas.parse({"NETSCALER_DISABLED_AREAS": "core"})
    assert unknown and "always on" in unknown[0]


def test_every_kind_and_binding_lives_in_the_area_of_its_resource():
    for k in lb.KINDS.values():
        assert k.area in areas.AREAS and areas.resource_area(k.resource) == k.area, k.name
    for b in lb.BINDINGS.values():
        assert areas.resource_area(b.resource) in lb.binding_areas(b), b.name
    assert areas.resource_area("vpnvserver") == "vpn"
    assert areas.resource_area("Interface") == "network"
    assert areas.resource_area("nshttpprofile") == "profiles"
    assert areas.resource_area("nsparam") == "system"
    assert areas.resource_area("subscriberprofile") == "other"
    assert areas.blocked("install") and areas.blocked("nsconfig") and areas.blocked("systemfile")
    assert not areas.blocked("nsip")


def test_disabled_areas_remove_tools_kinds_and_resources():
    """Areas are read at import, so check a fresh interpreter."""
    code = (
        "import asyncio, json\n"
        "from netscaler_mcp import server, lb\n"
        "names = {t.name for t in asyncio.run(server.mcp.list_tools())}\n"
        "errors = []\n"
        "for call in (lambda: lb.kind('vlan'), lambda: lb.binding('lb_vserver_appfw_policy')):\n"
        "    try:\n"
        "        call()\n"
        "    except ValueError as exc:\n"
        "        errors.append(str(exc))\n"
        "print(json.dumps({'names': sorted(names), 'errors': errors, 'removed': sorted(server._REMOVED_TOOLS)}))\n"
    )
    env = {**os.environ, "NETSCALER_DISABLED_AREAS": "vpn,ha,waf,network"}
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    out = json.loads(subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                                    check=True).stdout)
    names = set(out["names"])
    assert "ha_status" not in names and "ha_failover" not in names and "list_waf_rules" not in names
    assert "waf_violations" in names  # shared with bot, which is still on
    assert {"get_object", "nitro_apply", "nitro_get", "list_kinds", "list_bot_rules"} <= names
    assert "ha_status" in out["removed"]
    assert all("switched off" in e for e in out["errors"]) and len(out["errors"]) == 2


def test_nitro_get_and_apply_refuse_a_switched_off_area(ns, monkeypatch):
    monkeypatch.setattr(areas, "DISABLED", frozenset({"vpn"}))
    with pytest.raises(ValueError, match="'vpn' is switched off"):
        run(server.nitro_get("config", "vpnvserver"))
    with pytest.raises(ValueError, match="'vpn' is switched off"):
        run(server.nitro_apply("add", "vpnvserver", {"name": "gw", "servicetype": "SSL"}))
    monkeypatch.setattr(areas, "DISABLED", frozenset({"network"}))
    with pytest.raises(ValueError, match="area 'network'"):
        run(server.list_objects("vlan"))


# ---- catalogue -----------------------------------------------------------------------------------------

def test_list_kinds_overview_and_detail(ns):
    out = run(server.list_kinds())
    assert out["areas"]["network"]["system"] is True and out["areas"]["vpn"]["enabled"] is True
    assert "transform_policy" in out["by_area"]["transform"]["kinds"]
    assert "transform_global_policy" in out["by_area"]["transform"]["bindings"]
    detail = run(server.list_kinds(area="aaa"))
    ldap = next(k for k in detail["kinds"] if k["kind"] == "authentication_ldap_action")
    assert ldap["resource"] == "authenticationldapaction" and "ldapbinddnpassword" not in ldap["fields"]
    auth_bind = next(b for b in detail["bindings"] if b["binding"] == "authentication_vserver_policy")
    assert auth_bind["identity"] == ["policy"] and auth_bind["required"] == ["priority"]
    with pytest.raises(ValueError, match="area must be one of"):
        run(server.list_kinds(area="nope"))


# ---- new kinds through the generic tools ---------------------------------------------------------------------

def test_transform_setup_end_to_end(ns):
    run(server.add_object("transform_profile", "tf_app", {"type": "URL"}, dry_run=False))
    run(server.add_object("transform_action", "tfa_app", {"profilename": "tf_app", "priority": 10,
                                                          "requrlfrom": "https://old/(.*)", "requrlinto": "https://new/$1"},
                          dry_run=False))
    run(server.add_object("transform_policy", "tfp_app", {"rule": "true", "profilename": "tf_app"}, dry_run=False))
    out = run(server.change_bindings("lb_vserver_transform_policy", "vs_web",
                                     add=[{"policyname": "tfp_app", "priority": 100}], dry_run=False))
    assert out["steps"][0]["status"] == "bound"
    out = run(server.change_bindings("transform_global_policy", add=[{"policyname": "tfp_app", "priority": 50,
                                                                      "type": "REQ_DEFAULT"}], dry_run=False))
    assert out["steps"][0]["status"] == "bound"
    obj = run(server.get_object("transform_profile", "tf_app"))
    assert obj["transformprofile"]["type"] == "URL"
    lbv = run(server.get_object("lb_vserver", "vs_web"))
    assert lbv["bindings"]["lbvserver_transformpolicy_binding"][0]["policyname"] == "tfp_app"
    with pytest.raises(ValueError, match="needs profilename, priority"):
        run(server.add_object("transform_action", "tfa_x", {}))


def test_cache_global_binding_uses_policy_attribute(ns):
    run(server.add_object("cache_policy", "cp_img", {"rule": "HTTP.REQ.URL.ENDSWITH(\".png\")", "action": "CACHE"},
                          dry_run=False))
    out = run(server.change_bindings("cache_global_policy", add=[{"policy": "cp_img", "priority": 10,
                                                                  "type": "REQ_DEFAULT"}], dry_run=False))
    assert out["steps"][0]["status"] == "bound"
    method, resource, _, _, body = ns.writes[-1]
    assert (method, resource) == ("PUT", "cacheglobal_cachepolicy_binding") and body[resource]["policy"] == "cp_img"


def test_aaa_secrets_are_masked(ns):
    out = run(server.add_object("authentication_ldap_action", "ldap_corp",
                                {"serverip": "10.0.0.70", "ldapbinddn": "cn=svc", "ldapbinddnpassword": "s3cret"}))
    assert out["nitro"]["authenticationldapaction"]["ldapbinddnpassword"] == "***"


def test_network_writes_need_allow_system(ns):
    with pytest.raises(ValueError, match="NETSCALER_ALLOW_SYSTEM"):
        run(server.add_object("vlan", "20", {"aliasname": "dmz"}, dry_run=False))
    preview = run(server.add_object("vlan", "20", {"aliasname": "dmz"}))  # previews work without it
    assert preview["result"] == "would add"
    ns.use(allow_system=True)
    assert run(server.add_object("vlan", "20", {"aliasname": "dmz"}, dry_run=False))["result"] == "added"
    out = run(server.change_bindings("vlan_ip", "20", add=[{"ipaddress": "10.0.20.5", "netmask": "255.255.255.0"}],
                                     dry_run=False))
    assert out["steps"][0]["status"] == "bound"
    state = run(server.set_object_state("ns_ip", ["10.0.0.5"], enabled=False, dry_run=False))
    assert state["targets"][0]["result"] == "disabled"


def test_routes_are_looked_up_and_deleted_by_args(ns):
    ns.use(allow_system=True)
    out = run(server.add_object("route", "10.8.0.0", {"netmask": "255.255.0.0", "gateway": "10.0.0.1"}, dry_run=False))
    assert out["result"] == "added"
    again = run(server.add_object("route", "10.8.0.0", {"netmask": "255.255.0.0", "gateway": "10.0.0.1"}))
    assert again["result"].startswith("exists")
    got = run(server.get_object("route", "10.9.0.0"))
    assert got["count"] == 1 and got["route"][0]["gateway"] == "10.0.0.1"
    first = run(server.delete_object("route", ["10.9.0.0"], dry_run=False))  # deletes always confirm
    out = run(server.delete_object("route", ["10.9.0.0"], dry_run=False, confirm=first["confirm_code"]))
    assert out["targets"][0]["result"] == "deleted"
    method, resource, name, args, _ = ns.writes[-1]
    assert (method, resource, name) == ("DELETE", "route", None)
    assert args == {"network": "10.9.0.0", "netmask": "255.255.0.0", "gateway": "10.0.0.1"}


# ---- operations ------------------------------------------------------------------------------------------

def test_features_list_and_set(ns):
    assert run(server.list_features()) == {"features_on": ["CS", "LB", "REWRITE", "SSL"], "modes_on": ["L3", "USNIP"]}
    preview = run(server.set_features("feature", enable=["responder", "lb"], disable=["rewrite"]))
    assert preview["enable"] == {"LB": "already on", "RESPONDER": "would enable"}
    assert preview["disable"] == {"REWRITE": "would disable"}
    with pytest.raises(ValueError, match="NETSCALER_ALLOW_SYSTEM"):
        run(server.set_features("feature", enable=["RESPONDER"], dry_run=False))
    ns.use(allow_system=True)
    out = run(server.set_features("feature", enable=["RESPONDER"], disable=["REWRITE"], dry_run=False))
    assert out["enable"] == {"RESPONDER": "enabled"} and out["disable"] == {"REWRITE": "disabled"}
    assert ns.features["feature"] == ["CS", "LB", "RESPONDER", "SSL"]


def test_running_config_search_masks_secrets_and_diff_shows_unsaved(ns):
    out = run(server.search_running_config(contains="ldapaction"))
    assert out["matches"] == 1 and "-ldapBindDnPassword ***" in out["lines"][0] and "0123abcd" not in out["lines"][0]
    out = run(server.search_running_config(regex=r"^add (lb|transform) "))
    assert out["matches"] == 2
    diff = run(server.unsaved_changes())
    assert diff["configchanged"] == "YES"
    assert diff["diff"] == ["+ add transform profile tf_app", "- add lb vserver vs_old HTTP 10.0.0.29 80"]


def test_create_ssl_key_returns_the_csr_and_never_overwrites(ns):
    preview = run(server.create_ssl_key("app-2027", "app.example.com", "AT", "Vienna", "Example",
                                        san=["www.example.com", "10.0.0.20"]))
    assert preview["csr"]["sslcertreq create"]["subjectaltname"] == "DNS:app.example.com DNS:www.example.com IP:10.0.0.20"
    out = run(server.create_ssl_key("app-2027", "app.example.com", "AT", "Vienna", "Example", dry_run=False))
    assert out["csr_pem"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
    assert [a[:2] for a in ns.actions[-2:]] == [("sslrsakey", "create"), ("sslcertreq", "create")]
    assert "PRIVATE" not in json.dumps(out)
    with pytest.raises(ValueError, match="already exist"):
        run(server.create_ssl_key("app-2027", "app.example.com", "AT", "Vienna", "Example"))


def test_diagnostics_reads(ns):
    assert "ok" in run(server.ping("10.0.0.31"))["output"]
    assert ns.actions[-1][2] == {"hostName": "10.0.0.31", "c": 3}
    conns = run(server.list_connections("CONNECTION.DSTPORT.EQ(80)"))
    assert conns["connections"][0]["linkdestip"] == "10.0.0.31"
    assert run(server.list_persistence_sessions("vs_web"))["total"] == 1
    assert run(server.list_aaa_sessions(username="alice"))["sessions"][0]["publicip"] == "203.0.113.7"


def test_session_and_cache_operations(ns):
    out = run(server.clear_persistence_sessions("vs_web", dry_run=False))
    assert out["result"] == "cleared" and ns.actions[-1][:2] == ("lbpersistentsessions", "clear")
    with pytest.raises(ValueError, match="not both"):
        run(server.kill_aaa_sessions(username="alice", all_sessions=True))
    out = run(server.kill_aaa_sessions(username="alice", dry_run=False))
    assert out["sessions_matching"] == 1 and ns.actions[-1] == ("aaasession", "kill", {"username": "alice"})
    out = run(server.flush_cache("DEFAULT", host="app.example.com", dry_run=False))
    assert ns.actions[-1] == ("cachecontentgroup", "flush", {"name": "DEFAULT", "host": "app.example.com"})
    assert run(server.clear_stats(dry_run=False))["result"] == "cleared"


def test_packet_trace_needs_allow_system(ns):
    assert run(server.packet_trace("status"))["trace"]["state"] == "STOPPED"
    with pytest.raises(ValueError, match="NETSCALER_ALLOW_SYSTEM"):
        run(server.packet_trace("start", filter="CONNECTION.IP.EQ(10.0.0.5)", dry_run=False))
    ns.use(allow_system=True)
    run(server.packet_trace("start", filter="CONNECTION.IP.EQ(10.0.0.5)", seconds=60, dry_run=False))
    assert ns.actions[-1] == ("nstrace", "start", {"filter": "CONNECTION.IP.EQ(10.0.0.5)", "time": 60, "size": 164})
    assert run(server.packet_trace("stop", dry_run=False))["result"] == "stopped"


def test_ha_failover_always_confirms(ns):
    ns.use(allow_system=True)  # confirmation is off in this fixture
    first = run(server.ha_failover(dry_run=False))
    assert first["status"] == "confirmation_required" and first["nodes"][0]["state"] == "Primary"
    out = run(server.ha_failover(dry_run=False, confirm=first["confirm_code"]))
    assert out["result"] == "failover started" and ns.actions[-1] == ("hafailover", "Force", {"force": False})
    out = run(server.ha_sync(dry_run=False))
    assert ns.actions[-1] == ("hasync", "Force", {"force": True, "save": "YES"})


# ---- nitro_apply ------------------------------------------------------------------------------------------

def test_nitro_apply_previews_with_current_object_and_applies(ns):
    run(server.add_object("transform_profile", "tf_app", {"type": "URL"}, dry_run=False))
    preview = run(server.nitro_apply("set", "transformprofile", {"name": "tf_app", "onlytransformabsurlinbody": "ON"},
                                     name="tf_app"))
    assert preview["request"]["method"] == "PUT" and preview["current"]["type"] == "URL"
    assert preview["changes"] == {"onlytransformabsurlinbody": {"before": None, "after": "ON"}}
    run(server.nitro_apply("set", "transformprofile", {"name": "tf_app", "onlytransformabsurlinbody": "ON"},
                           name="tf_app", dry_run=False))
    assert ns.lb["transformprofile"]["tf_app"]["onlytransformabsurlinbody"] == "ON"
    run(server.nitro_apply("unset", "transformprofile", {"name": "tf_app"}, unset=["onlytransformabsurlinbody"],
                           dry_run=False))
    assert "onlytransformabsurlinbody" not in ns.lb["transformprofile"]["tf_app"]


def test_nitro_apply_guards(ns):
    for blocked in ("install", "reboot", "nsconfig", "systemfile", "nslicense"):
        with pytest.raises(ValueError, match="never written"):
            run(server.nitro_apply("action", blocked, {"x": 1}, action="go"))
    with pytest.raises(ValueError, match="use bind / unbind"):
        run(server.nitro_apply("add", "lbvserver_service_binding", {"name": "vs_web"}))
    with pytest.raises(ValueError, match="NETSCALER_ALLOW_SYSTEM"):
        run(server.nitro_apply("set", "nsparam", {"timezone": "GMT+01:00"}, dry_run=False))
    ns.use(allow_delete=False)
    with pytest.raises(ValueError, match="NETSCALER_ALLOW_DELETE"):
        run(server.nitro_apply("rm", "transformprofile", name="tf_x", dry_run=False))


def test_nitro_apply_rm_always_confirms_also_in_a_batch(ns):
    run(server.add_object("transform_profile", "tf_old", {"type": "URL"}, dry_run=False))
    first = run(server.nitro_apply("rm", "transformprofile", name="tf_old", dry_run=False))
    assert first["status"] == "confirmation_required"
    batch = run(server.apply_batch([{"tool": "nitro_apply", "args": {
        "operation": "rm", "resourcetype": "transformprofile", "name": "tf_old"}}], dry_run=False))
    assert batch["status"] == "confirmation_required" and "tf_old" in ns.lb["transformprofile"]
    run(server.nitro_apply("rm", "transformprofile", name="tf_old", dry_run=False, confirm=first["confirm_code"]))
    assert "tf_old" not in ns.lb["transformprofile"]


def test_limit_identifier_sends_mode_with_a_changed_limittype(ns):
    run(server.add_object("limit_identifier", "li_login", {"threshold": 10, "timeslice": 1000,
                                                           "mode": "REQUEST_RATE", "limittype": "BURSTY"},
                          dry_run=False))
    preview = run(server.update_object("limit_identifier", "li_login", {"limittype": "SMOOTH"}))
    assert preview["changes"]["mode"] == {"before": "REQUEST_RATE", "after": "REQUEST_RATE",
                                          "via": "sent with limittype"}
    run(server.update_object("limit_identifier", "li_login", {"limittype": "SMOOTH"}, dry_run=False))
    method, resource, _, _, body = ns.writes[-1]
    assert (method, resource) == ("PUT", "nslimitidentifier")
    assert body[resource] == {"limitidentifier": "li_login", "mode": "REQUEST_RATE", "limittype": "SMOOTH"}
    # mode is not sent when only other attributes change
    run(server.update_object("limit_identifier", "li_login", {"threshold": 20}, dry_run=False))
    assert "mode" not in ns.writes[-1][4]["nslimitidentifier"]
    # without a mode anywhere the change is refused before anything is sent
    run(server.add_object("limit_identifier", "li_plain", {"threshold": 5}, dry_run=False))
    with pytest.raises(ValueError, match="needs mode as well"):
        run(server.update_object("limit_identifier", "li_plain", {"limittype": "SMOOTH"}))
    out = run(server.update_object("limit_identifier", "li_plain", {"limittype": "SMOOTH", "mode": "REQUEST_RATE"},
                                   dry_run=False))
    assert "error" not in out and ns.writes[-1][4]["nslimitidentifier"]["mode"] == "REQUEST_RATE"
