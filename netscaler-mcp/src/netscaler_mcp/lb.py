"""Traffic-management objects for the generic config tools (no network, no MCP).

``KINDS`` maps the tool-facing kind names (``lb_vserver``, ``ssl_certkey``, ``rewrite_policy`` …) onto NITRO
resources: the key attribute, what an add needs, the trimmed view, how enable/disable is addressed and
which operations the resource supports. ``BINDINGS`` does the same for the bind/unbind relations
(vserver ← service, group ← member, vserver ← policy per feature, certificate ↔ vserver, global policy
bindings …). ``plan_bindings`` turns a requested add/remove list plus the live rows into ordered
bind/unbind steps. server.py only orchestrates the NITRO calls.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from . import areas
from .waf import settings_changes

# Attributes whose values are secrets: never shown in previews or results.
SECRET_ATTRS = frozenset({
    "passplain", "passcrypt", "password", "ldapbinddnpassword", "radkey", "clientsecret", "tacacssecret",
    "domainuserpasswd", "cookiepassphrase", "secret", "authkey", "pempassphrase", "challengepassword",
})


@dataclass(frozen=True)
class Kind:
    """One configurable object type."""

    name: str  # tool-facing name, e.g. 'lb_vserver'
    resource: str  # NITRO resource type, e.g. 'lbvserver'
    key: str  # identifying attribute: name / servicegroupname / policyname / monitorname / certkey …
    fields: tuple[str, ...]  # trimmed view
    required: tuple[str, ...] = ()  # an add needs these besides the key
    one_of: tuple[str, ...] = ()  # … and exactly one of these
    ident_extra: tuple[str, ...] = ()  # attributes set/unset need besides the key (lbmonitor: type)
    state_field: str | None = None  # where GET shows the run/admin state; None = no enable/disable
    graceful: bool = False  # disable takes delay + graceful
    addable: bool = True  # False: exists implicitly (the SSL side of a vserver / service)
    updatable: bool = True
    deletable: bool = True
    add_action: str | None = None  # add is POST ?action=<this> instead of a plain POST (html page Import)
    update_action_attrs: frozenset[str] = frozenset()  # sent with POST ?action=update, always (cert reload)
    multi: tuple[str, ...] = ()  # several records share the key; these attributes tell them apart (DNS)
    delete_by: tuple[str, ...] = ()  # DELETE ?args= taken from the live object (monitor type, record values)
    area: str = ""  # feature area (areas.py); NETSCALER_DISABLED_AREAS hides the kind
    by_args: bool = False  # no GET by name: look objects up with ?args=<key>:<name> (routes)
    # attribute → attributes a set must carry along when it changes (limit identifier: limittype needs mode)
    set_with: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @property
    def aggregate(self) -> str:
        return f"{self.resource}_binding"

    def can(self, operation: str) -> bool:
        return {"add": self.addable, "update": self.updatable, "delete": self.deletable}[operation]


_POLICY_FIELDS = ("name", "rule", "action", "undefaction", "hits", "comment")
_CERT_UPDATE = frozenset({"cert", "key", "password", "passplain", "inform", "nodomaincheck", "fipskey", "hsmkey"})

KINDS: dict[str, Kind] = {k.name: k for k in (
    # load balancing / content switching
    Kind("lb_vserver", "lbvserver", "name",
         ("name", "ipv46", "port", "servicetype", "curstate", "effectivestate", "lbmethod", "persistencetype",
          "timeout", "comment"),
         required=("servicetype",), state_field="curstate", area="lb"),
    Kind("cs_vserver", "csvserver", "name",
         ("name", "ipv46", "port", "servicetype", "curstate", "targettype", "comment"),
         required=("servicetype",), state_field="curstate", area="cs"),
    Kind("service", "service", "name",
         ("name", "servername", "ipaddress", "port", "servicetype", "svrstate", "comment"),
         required=("servicetype", "port"), one_of=("ip", "servername"), state_field="svrstate", graceful=True, area="lb"),
    Kind("service_group", "servicegroup", "servicegroupname",
         ("servicegroupname", "servicetype", "state", "servicegroupeffectivestate", "comment"),
         required=("servicetype",), state_field="state", graceful=True, area="lb"),
    Kind("server", "server", "name", ("name", "ipaddress", "domain", "state", "comment"),
         one_of=("ipaddress", "domain"), state_field="state", graceful=True, area="lb"),
    Kind("cs_policy", "cspolicy", "policyname", ("policyname", "rule", "action", "logaction", "hits"),
         required=("rule",), area="cs"),
    Kind("cs_action", "csaction", "name",
         ("name", "targetlbvserver", "targetvserver", "targetvserverexpr", "hits", "referencecount", "comment"),
         one_of=("targetlbvserver", "targetvserver", "targetvserverexpr"), area="cs"),
    Kind("monitor", "lbmonitor", "monitorname",
         ("monitorname", "type", "interval", "resptimeout", "retries", "destport", "httprequest", "respcode",
          "send", "recv", "secure", "state"),
         required=("type",), ident_extra=("type",), delete_by=("type",), area="lb"),
    # SSL
    Kind("ssl_certkey", "sslcertkey", "certkey",
         ("certkey", "cert", "key", "inform", "status", "daystoexpiration", "subject", "issuer",
          "clientcertnotafter", "expirymonitor", "notificationperiod", "linkcertkeyname"),
         required=("cert",), update_action_attrs=_CERT_UPDATE, area="ssl"),
    Kind("ssl_vserver", "sslvserver", "vservername",
         ("vservername", "sslprofile", "snienable", "clientauth", "ssl3", "tls1", "tls11", "tls12", "tls13"),
         addable=False, deletable=False, area="ssl"),
    Kind("ssl_service", "sslservice", "servicename",
         ("servicename", "sslprofile", "snienable", "serverauth", "commonname", "tls1", "tls11", "tls12", "tls13"),
         addable=False, deletable=False, area="ssl"),
    Kind("ssl_service_group", "sslservicegroup", "servicegroupname",
         ("servicegroupname", "sslprofile", "snienable", "serverauth", "commonname", "tls1", "tls11", "tls12",
          "tls13"),
         addable=False, deletable=False, area="ssl"),
    Kind("ssl_profile", "sslprofile", "name",
         ("name", "sslprofiletype", "ssl3", "tls1", "tls11", "tls12", "tls13", "snienable", "serverauth",
          "commonname", "hsts", "maxage", "denysslreneg", "sessreuse", "ecccurvebindings"), area="ssl"),
    Kind("ssl_policy", "sslpolicy", "name", ("name", "rule", "action", "reqaction", "hits", "comment"),
         required=("rule",), area="ssl"),
    Kind("ssl_action", "sslaction", "name",
         ("name", "clientauth", "clientcertverification", "clientcert", "certheader", "clientcertissuer",
          "clientcertsubject", "ssllogprofile", "forward", "comment"), area="ssl"),
    # rewrite / responder
    Kind("rewrite_policy", "rewritepolicy", "name", _POLICY_FIELDS, required=("rule", "action"), area="rewrite"),
    Kind("rewrite_action", "rewriteaction", "name",
         ("name", "type", "target", "stringbuilderexpr", "search", "refinesearch", "hits", "comment"),
         required=("type",), area="rewrite"),
    Kind("rewrite_policylabel", "rewritepolicylabel", "labelname", ("labelname", "transform", "numpol", "comment"),
         required=("transform",), area="rewrite"),
    Kind("responder_policy", "responderpolicy", "name", _POLICY_FIELDS, required=("rule", "action"), area="responder"),
    Kind("responder_action", "responderaction", "name",
         ("name", "type", "target", "htmlpage", "responsestatuscode", "reasonphrase", "hits", "comment"),
         required=("type",), area="responder"),
    Kind("responder_policylabel", "responderpolicylabel", "labelname",
         ("labelname", "policylabeltype", "numpol", "comment"), area="responder"),
    Kind("responder_htmlpage", "responderhtmlpage", "name", ("name", "comment"),
         required=("src",), add_action="Import", updatable=False, area="responder"),
    # pattern sets, data sets, string maps, named expressions
    Kind("policy_patset", "policypatset", "name", ("name", "indextype", "comment"), area="policy"),
    Kind("policy_dataset", "policydataset", "name", ("name", "type", "indextype", "comment"), required=("type",), area="policy"),
    Kind("policy_stringmap", "policystringmap", "name", ("name", "comment"), area="policy"),
    Kind("policy_expression", "policyexpression", "name", ("name", "value", "description", "comment", "type"),
         required=("value",), area="policy"),
    # GSLB
    Kind("gslb_vserver", "gslbvserver", "name",
         ("name", "servicetype", "curstate", "lbmethod", "iptype", "persistencetype", "comment"),
         required=("servicetype",), state_field="curstate", area="gslb"),
    Kind("gslb_service", "gslbservice", "servicename",
         ("servicename", "servicetype", "ipaddress", "servername", "port", "sitename", "state", "publicip",
          "publicport", "comment"),
         required=("servicetype", "port", "sitename"), one_of=("ip", "servername"), area="gslb"),
    Kind("gslb_site", "gslbsite", "sitename",
         ("sitename", "sitetype", "siteipaddress", "publicip", "metricexchange", "parentsite", "status"),
         required=("siteipaddress",), area="gslb"),
    # DNS records (several records may share a name; multi tells them apart)
    Kind("dns_a", "dnsaddrec", "hostname", ("hostname", "ipaddress", "ttl", "type"),
         required=("ipaddress",), multi=("ipaddress",), delete_by=("ipaddress",), updatable=False, area="dns"),
    Kind("dns_aaaa", "dnsaaaarec", "hostname", ("hostname", "ipv6address", "ttl", "type"),
         required=("ipv6address",), multi=("ipv6address",), delete_by=("ipv6address",), updatable=False, area="dns"),
    Kind("dns_cname", "dnscnamerec", "aliasname", ("aliasname", "canonicalname", "ttl", "type"),
         required=("canonicalname",), updatable=False, area="dns"),
    Kind("dns_txt", "dnstxtrec", "domain", ("domain", "String", "ttl", "recordid"),
         required=("String",), multi=("String",), delete_by=("recordid",), updatable=False, area="dns"),
    Kind("dns_ns", "dnsnsrec", "domain", ("domain", "nameserver", "ttl", "type"),
         required=("nameserver",), multi=("nameserver",), delete_by=("nameserver",), updatable=False, area="dns"),
    Kind("dns_soa", "dnssoarec", "domain",
         ("domain", "originserver", "contact", "serial", "refresh", "retry", "expire", "minimum", "ttl"),
         required=("originserver", "contact"), area="dns"),
)}


def _pol(name: str, resource: str, area: str, *, key: str = "name", extra: tuple[str, ...] = (),
         required: tuple[str, ...] = ("rule", "action")) -> Kind:
    """A rule → action policy (the common shape)."""
    return Kind(name, resource, key, (key, "rule", "action", *extra, "undefaction", "hits", "comment"),
                required=required, area=area)


def _label(name: str, resource: str, area: str, type_attr: str | None) -> Kind:
    """A policy label; ``type_attr`` names its required type attribute (None: no type)."""
    fields = ("labelname", *((type_attr,) if type_attr else ()), "numpol", "comment")
    return Kind(name, resource, "labelname", fields, required=(type_attr,) if type_attr else (), area=area)


# Everything else an engineer runs day to day (NITRO attribute names as in the adc-nitro-go structs).
KINDS.update({k.name: k for k in (
    # content switching / LB extras
    _label("cs_policylabel", "cspolicylabel", "cs", "cspolicylabeltype"),
    Kind("lb_group", "lbgroup", "name",
         ("name", "persistencetype", "persistencebackup", "backuppersistencetimeout", "persistmask", "cookiename",
          "cookiedomain", "timeout", "rule", "usevserverpersistency"), area="lb"),
    # transform
    Kind("transform_profile", "transformprofile", "name", ("name", "type", "onlytransformabsurlinbody", "comment"),
         area="transform"),
    Kind("transform_action", "transformaction", "name",
         ("name", "profilename", "priority", "state", "requrlfrom", "requrlinto", "resurlfrom", "resurlinto",
          "cookiedomainfrom", "cookiedomaininto", "comment"),
         required=("profilename", "priority"), area="transform"),
    _pol("transform_policy", "transformpolicy", "transform", extra=("profilename", "logaction"),
         required=("rule", "profilename")),
    _label("transform_policylabel", "transformpolicylabel", "transform", "policylabeltype"),
    # integrated caching
    Kind("cache_contentgroup", "cachecontentgroup", "name",
         ("name", "type", "relexpiry", "absexpiry", "heurexpiryparam", "maxressize", "memlimit", "hitparams",
          "invalparams", "hitselector", "invalselector", "prefetch", "cachecontrol", "insertage", "insertvia",
          "cachenuminmemorycached"), area="cache"),
    Kind("cache_policy", "cachepolicy", "policyname",
         ("policyname", "rule", "action", "storeingroup", "invalgroups", "invalobjects", "undefaction", "hits"),
         required=("rule", "action"), area="cache"),
    Kind("cache_selector", "cacheselector", "selectorname", ("selectorname", "rule"), required=("rule",),
         area="cache"),
    _label("cache_policylabel", "cachepolicylabel", "cache", "evaluates"),
    # compression
    Kind("cmp_action", "cmpaction", "name", ("name", "cmptype", "addvaryheader", "varyheadervalue", "deltatype"),
         required=("cmptype",), area="compression"),
    Kind("cmp_policy", "cmppolicy", "name", ("name", "rule", "resaction", "hits"), required=("rule", "resaction"),
         area="compression"),
    _label("cmp_policylabel", "cmppolicylabel", "compression", "type"),
    # authentication / authorization / AAA-TM
    Kind("authentication_vserver", "authenticationvserver", "name",
         ("name", "servicetype", "ipv46", "port", "authentication", "authenticationdomain", "samesite",
          "maxloginattempts", "failedlogintimeout", "curstate", "comment"),
         required=("servicetype",), state_field="curstate", area="aaa"),
    Kind("authentication_ldap_action", "authenticationldapaction", "name",
         ("name", "serverip", "servername", "serverport", "sectype", "authtimeout", "ldapbase", "ldapbinddn",
          "ldaploginname", "searchfilter", "groupattrname", "subattributename", "ssonameattribute",
          "nestedgroupextraction", "authentication", "requireuser", "passwdchange", "validateservercert"),
         area="aaa"),
    Kind("authentication_radius_action", "authenticationradiusaction", "name",
         ("name", "serverip", "servername", "serverport", "authtimeout", "radnasip", "radnasid", "radvendorid",
          "radattributetype", "passencoding", "accounting"), area="aaa"),
    Kind("authentication_saml_action", "authenticationsamlaction", "name",
         ("name", "samlidpcertname", "samlsigningcertname", "samlredirecturl", "samlissuername", "samluserfield",
          "samlbinding", "relaystaterule", "signaturealg", "digestmethod", "requestedauthncontext", "logouturl",
          "metadataurl"), area="aaa"),
    Kind("authentication_oauth_action", "authenticationoauthaction", "name",
         ("name", "oauthtype", "authorizationendpoint", "tokenendpoint", "clientid", "issuer", "userinfourl",
          "certendpoint", "audience", "usernamefield", "graphendpoint", "metadataurl", "tokenendpointauthmethod"),
         area="aaa"),
    Kind("authentication_tacacs_action", "authenticationtacacsaction", "name",
         ("name", "serverip", "serverport", "authtimeout", "authorization", "accounting", "auditfailedcmds"),
         area="aaa"),
    Kind("authentication_cert_action", "authenticationcertaction", "name",
         ("name", "twofactor", "usernamefield", "groupnamefield", "defaultauthenticationgroup"), area="aaa"),
    Kind("authentication_negotiate_action", "authenticationnegotiateaction", "name",
         ("name", "domain", "domainuser", "ntlmpath", "keytab", "defaultauthenticationgroup"), area="aaa"),
    _pol("authentication_policy", "authenticationpolicy", "aaa", extra=("logaction",)),
    _label("authentication_policylabel", "authenticationpolicylabel", "aaa", None),
    Kind("authentication_loginschema", "authenticationloginschema", "name",
         ("name", "authenticationschema", "userexpression", "passwdexpression", "usercredentialindex",
          "passwordcredentialindex", "authenticationstrength", "ssocredentials"),
         required=("authenticationschema",), area="aaa"),
    _pol("authentication_loginschema_policy", "authenticationloginschemapolicy", "aaa"),
    Kind("authentication_authnprofile", "authenticationauthnprofile", "name",
         ("name", "authnvsname", "authenticationhost", "authenticationdomain", "authenticationlevel"),
         required=("authnvsname",), area="aaa"),
    _pol("authorization_policy", "authorizationpolicy", "aaa"),
    Kind("tm_session_action", "tmsessionaction", "name",
         ("name", "sesstimeout", "defaultauthorizationaction", "sso", "ssocredential", "ssodomain",
          "httponlycookie", "kcdaccount", "persistentcookie", "persistentcookievalidity", "homepage"), area="aaa"),
    _pol("tm_session_policy", "tmsessionpolicy", "aaa"),
    Kind("tm_traffic_action", "tmtrafficaction", "name",
         ("name", "apptimeout", "sso", "formssoaction", "persistentcookie", "initiatelogout", "kcdaccount",
          "samlssoprofile", "forcedtimeout", "forcedtimeoutval", "userexpression", "passwdexpression"),
         area="aaa"),
    _pol("tm_traffic_policy", "tmtrafficpolicy", "aaa"),
    Kind("aaa_user", "aaauser", "username", ("username", "loggedin"), area="aaa"),
    Kind("aaa_group", "aaagroup", "groupname", ("groupname", "weight", "loggedin"), area="aaa"),
    # audit logging
    Kind("audit_syslog_action", "auditsyslogaction", "name",
         ("name", "serverip", "serverdomainname", "lbvservername", "serverport", "loglevel", "logfacility",
          "transport", "tcp", "acl", "timezone", "userdefinedauditlog", "appflowexport", "managementlog",
          "maxlogdatasizetohold"),
         required=("loglevel",), one_of=("serverip", "serverdomainname", "lbvservername"), area="logging"),
    _pol("audit_syslog_policy", "auditsyslogpolicy", "logging"),
    Kind("audit_nslog_action", "auditnslogaction", "name",
         ("name", "serverip", "serverdomainname", "serverport", "loglevel", "logfacility", "tcp", "acl", "timezone",
          "userdefinedauditlog", "appflowexport"),
         required=("loglevel",), one_of=("serverip", "serverdomainname"), area="logging"),
    _pol("audit_nslog_policy", "auditnslogpolicy", "logging"),
    Kind("audit_message_action", "auditmessageaction", "name",
         ("name", "loglevel", "stringbuilderexpr", "logtonewnslog", "bypasssafetycheck", "hits"),
         required=("loglevel", "stringbuilderexpr"), area="logging"),
    # rate limiting
    Kind("limit_identifier", "nslimitidentifier", "limitidentifier",
         ("limitidentifier", "threshold", "timeslice", "mode", "limittype", "selectorname", "maxbandwidth",
          "trapsintimeslice", "hits", "drop"),
         set_with=(("limittype", ("mode",)),), area="ratelimit"),
    Kind("limit_selector", "nslimitselector", "selectorname", ("selectorname", "rule"), required=("rule",),
         area="ratelimit"),
    Kind("stream_selector", "streamselector", "name", ("name", "rule"), required=("rule",), area="ratelimit"),
    Kind("stream_identifier", "streamidentifier", "name",
         ("name", "selectorname", "interval", "samplecount", "sort", "snmptrap", "appflowlog",
          "maxtransactionthreshold", "mintransactionthreshold", "acceptancethreshold", "breachthreshold"),
         required=("selectorname",), area="ratelimit"),
    # AppQoE / spillover
    Kind("appqoe_action", "appqoeaction", "name",
         ("name", "priority", "respondwith", "customfile", "altcontentsvcname", "altcontentpath", "polqdepth",
          "priqdepth", "maxconn", "delay", "dostrigexpression", "dosaction", "tcpprofile"), area="appqoe"),
    _pol("appqoe_policy", "appqoepolicy", "appqoe"),
    Kind("spillover_action", "spilloveraction", "name", ("name", "action"), required=("action",),
         area="spillover"),
    _pol("spillover_policy", "spilloverpolicy", "spillover"),
    # profiles
    Kind("tcp_profile", "nstcpprofile", "name",
         ("name", "ws", "wsval", "sack", "nagle", "mss", "maxburst", "initialcwnd", "flavor", "ka",
          "kaconnidletime", "buffersize", "sendbuffsize", "dynamicreceivebuffering", "ecn", "timestamp", "dsack",
          "frto", "minrto", "syncookie", "mptcp", "rstwindowattenuate", "spoofsyndrop"), area="profiles"),
    Kind("http_profile", "nshttpprofile", "name",
         ("name", "dropinvalreqs", "markhttp09inval", "markconnreqinval", "conmultiplex", "maxreusepool",
          "websocket", "http2", "http2direct", "http2maxconcurrentstreams", "http3", "reqtimeout", "adpttimeout",
          "persistentetag", "maxheaderlen", "clientiphdrexpr", "dropextradata", "dropextracrlf"), area="profiles"),
    Kind("net_profile", "netprofile", "name",
         ("name", "td", "srcip", "srcippersistency", "overridelsn", "mbf", "proxyprotocol",
          "proxyprotocoltxversion"), area="profiles"),
    Kind("lb_profile", "lbprofile", "lbprofilename",
         ("lbprofilename", "dbslb", "processlocal", "httponlycookieflag", "usesecuredpersistencecookie",
          "useencryptedpersistencecookie", "literaladccookieattribute", "computedadccookieattribute",
          "lbhashalgorithm", "lbhashfingers"), area="profiles"),
    # policy extras
    Kind("policy_httpcallout", "policyhttpcallout", "name",
         ("name", "ipaddress", "port", "vserver", "returntype", "httpmethod", "hostexpr", "urlstemexpr", "headers",
          "parameters", "bodyexpr", "fullreqexpr", "scheme", "resultexpr", "cacheforsecs", "hits", "comment"),
         area="policy"),
    Kind("policy_urlset", "policyurlset", "name",
         ("name", "url", "interval", "privateset", "subdomainexactmatch", "delimiter", "rowseparator", "comment"),
         area="policy"),
    Kind("policy_map", "policymap", "mappolicyname", ("mappolicyname", "sd", "su", "td", "tu"),
         required=("sd", "td"), area="policy"),
    # SSL extras
    Kind("ssl_cipher_group", "sslcipher", "ciphergroupname", ("ciphergroupname", "description"),
         updatable=False, area="ssl"),
    Kind("ssl_crl", "sslcrl", "crlname",
         ("crlname", "crlpath", "inform", "refresh", "cacert", "method", "server", "url", "port", "interval", "day",
          "time", "daystoexpiration", "lastupdate", "nextupdate", "issuer"), required=("crlpath",), area="ssl"),
    Kind("ssl_ocsp_responder", "sslocspresponder", "name",
         ("name", "url", "cache", "cachetimeout", "batchingdepth", "batchingdelay", "resptimeout", "respondercert",
          "trustresponder", "producedattimeskew", "signingcert", "usenonce", "insertclientcert", "httpmethod"),
         required=("url",), area="ssl"),
    Kind("ssl_cacertgroup", "sslcacertgroup", "cacertgroupname", ("cacertgroupname",), updatable=False,
         area="ssl"),
    _label("ssl_policylabel", "sslpolicylabel", "ssl", "type"),
    # cache redirection
    Kind("cr_vserver", "crvserver", "name",
         ("name", "servicetype", "ipv46", "port", "cachetype", "redirect", "onpolicymatch", "precedence", "arp",
          "td", "curstate", "comment"),
         required=("servicetype",), state_field="curstate", area="cr"),
    Kind("cr_policy", "crpolicy", "policyname", ("policyname", "rule", "action", "hits"), required=("rule",),
         area="cr"),
    Kind("cr_action", "craction", "name", ("name", "type", "comment"), required=("type",), area="cr"),
    # content inspection
    Kind("contentinspection_profile", "contentinspectionprofile", "name",
         ("name", "type", "ingressinterface", "ingressvlan", "egressinterface", "egressvlan", "iptunnel"),
         required=("type",), area="contentinspection"),
    Kind("contentinspection_action", "contentinspectionaction", "name",
         ("name", "type", "servername", "serverip", "serverport", "icapprofilename", "ifserverdown"),
         required=("type",), area="contentinspection"),
    _pol("contentinspection_policy", "contentinspectionpolicy", "contentinspection"),
    Kind("icap_profile", "nsicapprofile", "name",
         ("name", "mode", "uri", "hostheader", "useragent", "preview", "previewlength", "queryparams",
          "connectionkeepalive", "allow204", "inserticapheaders", "inserthttprequest", "reqtimeout",
          "reqtimeoutaction", "logaction"), required=("uri", "mode"), area="contentinspection"),
    # AppFlow / analytics
    Kind("appflow_collector", "appflowcollector", "name", ("name", "ipaddress", "port", "netprofile", "transport"),
         required=("ipaddress",), area="appflow"),
    Kind("appflow_action", "appflowaction", "name",
         ("name", "collectors", "clientsidemeasurements", "pagetracking", "webinsight", "securityinsight",
          "botinsight", "ciinsight", "videoanalytics", "distributionalgorithm", "metricslog", "transactionlog",
          "comment"), required=("collectors",), area="appflow"),
    _pol("appflow_policy", "appflowpolicy", "appflow"),
    Kind("analytics_profile", "analyticsprofile", "name",
         ("name", "type", "collectors", "httpclientsidemeasurements", "httppagetracking", "httpurl", "httphost",
          "httpmethod", "httpuseragent", "integratedcache", "auditlogs", "events", "analyticsauthtoken"),
         required=("type",), area="appflow"),
    # network (NETSCALER_ALLOW_SYSTEM for writes)
    Kind("ns_ip", "nsip", "ipaddress",
         ("ipaddress", "netmask", "type", "vserver", "mgmtaccess", "gui", "ssh", "snmp", "telnet", "ftp",
          "restrictaccess", "dynamicrouting", "hostroute", "arp", "icmp", "td", "state", "ownernode", "vrid"),
         required=("netmask",), state_field="state", area="network"),
    Kind("ns_ip6", "nsip6", "ipv6address",
         ("ipv6address", "scope", "type", "vlan", "nd", "icmp", "vserver", "mgmtaccess", "gui", "ssh", "snmp",
          "restrictaccess", "dynamicrouting", "hostroute", "td", "state"), state_field="state", area="network"),
    Kind("vlan", "vlan", "id", ("id", "aliasname", "mtu", "sharing", "dynamicrouting", "ipv6dynamicrouting"),
         area="network"),
    Kind("route", "route", "network",
         ("network", "netmask", "gateway", "vlan", "distance", "cost", "weight", "advertise", "protocol", "msr",
          "monitor", "td", "routetype", "type"),
         required=("netmask", "gateway"), multi=("netmask", "gateway"), delete_by=("netmask", "gateway"),
         updatable=False, by_args=True, area="network"),
    Kind("route6", "route6", "network",
         ("network", "gateway", "vlan", "distance", "cost", "weight", "advertise", "msr", "monitor", "td", "type"),
         required=("gateway",), multi=("gateway",), delete_by=("gateway",), updatable=False, by_args=True,
         area="network"),
    Kind("interface", "Interface", "id",
         ("id", "description", "ifalias", "intfstate", "linkstate", "state", "speed", "duplex", "autoneg",
          "flowctl", "mtu", "tagall", "haheartbeat", "hamonitor", "lacpmode", "lacpkey", "vlan", "mac"),
         state_field="state", addable=False, deletable=False, area="network"),
    Kind("channel", "channel", "id",
         ("id", "ifnum", "state", "mode", "conndistr", "macdistr", "lamac", "speed", "flowctl", "hamonitor",
          "haheartbeat", "tagall", "trunk", "ifalias", "mtu", "linkredundancy"), state_field="state",
         area="network"),
    Kind("ns_acl", "nsacl", "aclname",
         ("aclname", "aclaction", "srcip", "srcipval", "destip", "destipval", "srcport", "srcportval", "destport",
          "destportval", "protocol", "priority", "td", "vlan", "interface", "established", "logstate", "ratelimit",
          "state", "kernelstate", "hits"),
         required=("aclaction",), state_field="state", area="network"),
    Kind("ns_pbr", "nspbr", "name",
         ("name", "action", "srcip", "srcipval", "destip", "destipval", "srcport", "srcportval", "destport",
          "destportval", "nexthop", "nexthopval", "iptunnel", "protocol", "priority", "vlan", "interface", "msr",
          "monitor", "td", "state", "kernelstate", "hits"),
         required=("action",), state_field="state", area="network"),
    Kind("rnat", "rnat", "name",
         ("name", "network", "netmask", "aclname", "redirectport", "td", "srcippersistency", "useproxyport",
          "ownergroup"), area="network"),
    Kind("traffic_domain", "nstrafficdomain", "td", ("td", "aliasname", "vmac", "state"), area="network"),
    Kind("ipset", "ipset", "name", ("name", "td"), updatable=False, area="network"),
    Kind("arp", "arp", "ipaddress", ("ipaddress", "td", "mac", "ifnum", "vlan", "ownernode", "timeout", "state"),
         required=("mac", "ifnum"), updatable=False, area="network"),
    Kind("vrid", "vrid", "id",
         ("id", "priority", "preemption", "sharing", "tracking", "ownernode", "trackifnumpriority",
          "preemptiondelaytimer", "state"), area="network"),
    # system (NETSCALER_ALLOW_SYSTEM for writes)
    Kind("system_user", "systemuser", "username",
         ("username", "externalauth", "promptstring", "timeout", "logging", "maxsession",
          "allowedmanagementinterface"), area="system"),
    Kind("system_group", "systemgroup", "groupname",
         ("groupname", "promptstring", "timeout", "allowedmanagementinterface"), area="system"),
    Kind("system_cmdpolicy", "systemcmdpolicy", "policyname", ("policyname", "action", "cmdspec"),
         required=("action", "cmdspec"), area="system"),
    Kind("ntp_server", "ntpserver", "serverip",
         ("serverip", "servername", "minpoll", "maxpoll", "autokey", "key", "preferredntpserver"), area="system"),
    Kind("snmp_manager", "snmpmanager", "ipaddress", ("ipaddress", "netmask", "domainresolveretry"),
         area="system"),
    Kind("snmp_community", "snmpcommunity", "communityname", ("communityname", "permissions"),
         required=("permissions",), updatable=False, area="system"),
)})

# Settings clone_app_setup copies from a template (configuration, not identity or runtime state).
COPY_ATTRS = {
    "lb_vserver": ("servicetype", "lbmethod", "persistencetype", "timeout", "persistencebackup",
                   "backuppersistencetimeout", "cookiename", "clttimeout", "httpprofilename", "tcpprofilename",
                   "netprofile", "appflowlog", "downstateflush", "rhistate", "backuplbmethod"),
    "service_group": ("servicetype", "cip", "cipheader", "usip", "useproxyport", "sp", "clttimeout", "svrtimeout",
                      "cka", "tcpb", "cmp", "maxclient", "maxreq", "healthmonitor", "downstateflush", "appflowlog",
                      "httpprofilename", "tcpprofilename", "netprofile", "autoscale"),
}


@dataclass(frozen=True)
class Binding:
    """One bind/unbind relation: ``parent`` kind ← entries identified by ``identity``."""

    name: str  # tool-facing name, e.g. 'lb_vserver_service'
    resource: str  # NITRO binding resource
    parent: str | None  # Kind name of the object the entries are bound to; None = global binding
    identity: tuple[str, ...]  # attributes that identify one bound entry (also the DELETE args)
    fields: tuple[str, ...]  # trimmed view of a bound row
    required: tuple[str, ...] = ()  # a bind needs these besides the identity
    single: bool = False  # at most one entry (a new one replaces the old)
    shortcut: str = ""  # how a plain string entry reads, for the error messages
    delete_extra: tuple[str, ...] = ()  # more DELETE args, taken from the live row when set (bindpoint …)
    link: bool = False  # not a binding resource: POST <parent>?action=link / unlink (certificate chain)
    area: str = ""  # feature area; empty = the parent's (a vserver's appfw policies: 'waf' and 'lb')

    @property
    def parent_attr(self) -> str:
        return KINDS[self.parent].key if self.parent else ""


_POLICY_BIND_FIELDS = ("policyname", "priority", "gotopriorityexpression", "bindpoint", "invoke", "labeltype",
                       "labelname")
_CERT_BIND_FIELDS = ("certkeyname", "snicert", "ca", "crlcheck", "ocspcheck", "skipcaname")
# Policy features that bind to LB / CS vservers as <vserver>_<feature>policy_binding → their area.
FEATURE_AREAS = {
    "responder": "responder", "rewrite": "rewrite", "appfw": "waf", "bot": "bot", "cache": "cache",
    "cmp": "compression", "transform": "transform", "appqoe": "appqoe", "spillover": "spillover",
    "authorization": "aaa", "tmtraffic": "aaa", "auditsyslog": "logging", "auditnslog": "logging",
    "contentinspection": "contentinspection", "appflow": "appflow",
}
FEATURES = tuple(FEATURE_AREAS)


def _policy_binding(name: str, resource: str, parent: str | None, extra: tuple[str, ...], *, area: str = "",
                    ident: str = "policyname") -> Binding:
    fields = _POLICY_BIND_FIELDS if ident == "policyname" else (ident, *_POLICY_BIND_FIELDS[1:])
    return Binding(name, resource, parent, (ident,), fields + extra, required=("priority",),
                   delete_extra=("bindpoint", "type", "priority"),
                   shortcut="'<policy>' (needs priority, so pass an object)", area=area)


def _global(name: str, resource: str, area: str, ident: str = "policyname") -> Binding:
    """A global policy binding (no parent; type = bind point such as REQ_DEFAULT / RES_OVERRIDE)."""
    return _policy_binding(name, resource, None, ("type",), area=area, ident=ident)


def _simple(name: str, resource: str, parent: str, ident: tuple[str, ...], extra: tuple[str, ...] = (), *,
            required: tuple[str, ...] = ()) -> Binding:
    """A plain relation: entries identified by ``ident`` (first attribute = the string shortcut)."""
    return Binding(name, resource, parent, ident, ident + extra, required=required, shortcut=f"'<{ident[0]}>'")


BINDINGS: dict[str, Binding] = {b.name: b for b in (
    Binding("lb_vserver_service", "lbvserver_service_binding", "lb_vserver", ("servicename",),
            ("servicename", "ipv46", "port", "servicetype", "curstate", "weight"), shortcut="'<service>'"),
    Binding("lb_vserver_service_group", "lbvserver_servicegroup_binding", "lb_vserver", ("servicegroupname",),
            ("servicegroupname", "weight"), shortcut="'<service group>'"),
    Binding("service_group_member", "servicegroup_servicegroupmember_binding", "service_group",
            ("servername", "port"), ("servername", "ip", "port", "weight", "state", "svrstate"),
            required=("port",), shortcut="'<server or IP>:<port>'"),
    Binding("service_monitor", "service_lbmonitor_binding", "service", ("monitor_name",),
            ("monitor_name", "monstate", "weight"), shortcut="'<monitor>'"),
    Binding("service_group_monitor", "servicegroup_lbmonitor_binding", "service_group", ("monitor_name",),
            ("monitor_name", "monstate", "weight"), shortcut="'<monitor>'"),
    Binding("cs_vserver_policy", "csvserver_cspolicy_binding", "cs_vserver", ("policyname",),
            ("policyname", "priority", "targetlbvserver", "gotopriorityexpression", "bindpoint", "hits"),
            required=("priority",), delete_extra=("bindpoint",),
            shortcut="'<policy>' (needs priority, so pass an object)"),
    Binding("cs_vserver_default", "csvserver_lbvserver_binding", "cs_vserver", ("lbvserver",),
            ("lbvserver",), single=True, shortcut="'<lb vserver>'"),
    # policies per feature on LB / CS vservers, analytics profiles
    *(_policy_binding(f"lb_vserver_{f}_policy", f"lbvserver_{f}policy_binding", "lb_vserver", ("hits",),
                      area=a) for f, a in FEATURE_AREAS.items()),
    *(_policy_binding(f"cs_vserver_{f}_policy", f"csvserver_{f}policy_binding", "cs_vserver", ("hits",),
                      area=a) for f, a in FEATURE_AREAS.items()),
    Binding("lb_vserver_analytics_profile", "lbvserver_analyticsprofile_binding", "lb_vserver",
            ("analyticsprofile",), ("analyticsprofile",), shortcut="'<analytics profile>'", area="appflow"),
    Binding("cs_vserver_analytics_profile", "csvserver_analyticsprofile_binding", "cs_vserver",
            ("analyticsprofile",), ("analyticsprofile",), shortcut="'<analytics profile>'", area="appflow"),
    # SSL
    # snicert is part of the identity: one certificate may be bound both as default and as SNI certificate
    Binding("ssl_vserver_certkey", "sslvserver_sslcertkey_binding", "ssl_vserver", ("certkeyname", "snicert"),
            _CERT_BIND_FIELDS, delete_extra=("ca", "crlcheck", "ocspcheck"), shortcut="'<certkey>'"),
    Binding("ssl_service_certkey", "sslservice_sslcertkey_binding", "ssl_service", ("certkeyname", "snicert"),
            _CERT_BIND_FIELDS, delete_extra=("ca", "crlcheck", "ocspcheck"), shortcut="'<certkey>'"),
    Binding("ssl_service_group_certkey", "sslservicegroup_sslcertkey_binding", "ssl_service_group",
            ("certkeyname", "snicert"), _CERT_BIND_FIELDS, delete_extra=("ca", "crlcheck", "ocspcheck"),
            shortcut="'<certkey>'"),
    _policy_binding("ssl_vserver_policy", "sslvserver_sslpolicy_binding", "ssl_vserver", ("type",)),
    Binding("ssl_profile_cipher", "sslprofile_sslcipher_binding", "ssl_profile", ("ciphername",),
            ("ciphername", "cipherpriority", "description"), shortcut="'<cipher or cipher group>'"),
    Binding("ssl_certkey_link", "sslcertkey", "ssl_certkey", ("linkcertkeyname",), ("linkcertkeyname",),
            single=True, link=True, shortcut="'<CA certkey>'"),
    # global bindings and policy labels
    _global("rewrite_global_policy", "rewriteglobal_rewritepolicy_binding", "rewrite"),
    _global("responder_global_policy", "responderglobal_responderpolicy_binding", "responder"),
    _policy_binding("rewrite_policylabel_policy", "rewritepolicylabel_rewritepolicy_binding",
                    "rewrite_policylabel", ()),
    _policy_binding("responder_policylabel_policy", "responderpolicylabel_responderpolicy_binding",
                    "responder_policylabel", ()),
    # pattern sets, data sets, string maps
    Binding("policy_patset_pattern", "policypatset_pattern_binding", "policy_patset", ("String",),
            ("String", "index", "charset", "comment"), shortcut="'<pattern>'"),
    Binding("policy_dataset_value", "policydataset_value_binding", "policy_dataset", ("value",),
            ("value", "index", "endrange", "comment"), shortcut="'<value>'"),
    Binding("policy_stringmap_pattern", "policystringmap_pattern_binding", "policy_stringmap", ("key",),
            ("key", "value", "comment"), required=("value",), shortcut="{'key': ..., 'value': ...}"),
    # GSLB
    Binding("gslb_vserver_service", "gslbvserver_gslbservice_binding", "gslb_vserver", ("servicename",),
            ("servicename", "weight", "order", "curstate", "ipaddress", "port"), shortcut="'<gslb service>'"),
    Binding("gslb_vserver_domain", "gslbvserver_domain_binding", "gslb_vserver", ("domainname",),
            ("domainname", "ttl", "backupip", "cookiedomain", "cookietimeout", "sitedomainttl"),
            shortcut="'<domain>'"),
    # --- added in 1.5.0 ---
    # CS / LB extras
    Binding("cs_policylabel_policy", "cspolicylabel_cspolicy_binding", "cs_policylabel", ("policyname",),
            ("policyname", "priority", "targetvserver", "gotopriorityexpression", "invoke", "labeltype",
             "labelname"), required=("priority",), delete_extra=("priority",),
            shortcut="'<policy>' (needs priority, so pass an object)"),
    _simple("lb_group_vserver", "lbgroup_lbvserver_binding", "lb_group", ("vservername",)),
    Binding("cr_vserver_default", "crvserver_lbvserver_binding", "cr_vserver", ("lbvserver",), ("lbvserver",),
            single=True, shortcut="'<lb vserver>'"),
    # global policy bindings
    _global("transform_global_policy", "transformglobal_transformpolicy_binding", "transform"),
    _global("cache_global_policy", "cacheglobal_cachepolicy_binding", "cache", ident="policy"),
    _global("cmp_global_policy", "cmpglobal_cmppolicy_binding", "compression"),
    _global("audit_syslog_global_policy", "auditsyslogglobal_auditsyslogpolicy_binding", "logging"),
    _global("audit_nslog_global_policy", "auditnslogglobal_auditnslogpolicy_binding", "logging"),
    _global("ssl_global_policy", "sslglobal_sslpolicy_binding", "ssl"),
    _global("appflow_global_policy", "appflowglobal_appflowpolicy_binding", "appflow"),
    _global("contentinspection_global_policy", "contentinspectionglobal_contentinspectionpolicy_binding",
            "contentinspection"),
    _global("tm_global_session_policy", "tmglobal_tmsessionpolicy_binding", "aaa"),
    _global("appqoe_global_policy", "appqoeglobal_appqoepolicy_binding", "appqoe"),
    # policy labels
    _policy_binding("transform_policylabel_policy", "transformpolicylabel_transformpolicy_binding",
                    "transform_policylabel", ()),
    _policy_binding("cache_policylabel_policy", "cachepolicylabel_cachepolicy_binding", "cache_policylabel", ()),
    _policy_binding("cmp_policylabel_policy", "cmppolicylabel_cmppolicy_binding", "cmp_policylabel", ()),
    _policy_binding("ssl_policylabel_policy", "sslpolicylabel_sslpolicy_binding", "ssl_policylabel", ()),
    _policy_binding("authentication_policylabel_policy", "authenticationpolicylabel_authenticationpolicy_binding",
                    "authentication_policylabel", ("nextfactor",)),
    # authentication vserver (binds with 'policy', not 'policyname')
    _policy_binding("authentication_vserver_policy", "authenticationvserver_authenticationpolicy_binding",
                    "authentication_vserver", ("nextfactor", "secondary", "groupextraction"), ident="policy"),
    _policy_binding("authentication_vserver_loginschema_policy",
                    "authenticationvserver_authenticationloginschemapolicy_binding", "authentication_vserver", (),
                    ident="policy"),
    _policy_binding("authentication_vserver_session_policy", "authenticationvserver_tmsessionpolicy_binding",
                    "authentication_vserver", (), ident="policy"),
    _simple("aaa_group_user", "aaagroup_aaauser_binding", "aaa_group", ("username",)),
    _policy_binding("aaa_user_authorization_policy", "aaauser_authorizationpolicy_binding", "aaa_user", (),
                    ident="policy"),
    _policy_binding("aaa_group_authorization_policy", "aaagroup_authorizationpolicy_binding", "aaa_group", (),
                    ident="policy"),
    _policy_binding("aaa_user_session_policy", "aaauser_tmsessionpolicy_binding", "aaa_user", (), ident="policy"),
    _policy_binding("aaa_group_session_policy", "aaagroup_tmsessionpolicy_binding", "aaa_group", (),
                    ident="policy"),
    # SSL extras
    _simple("ssl_cipher_group_cipher", "sslcipher_sslciphersuite_binding", "ssl_cipher_group", ("ciphername",),
            ("cipherpriority", "description")),
    _simple("ssl_vserver_cipher", "sslvserver_sslcipher_binding", "ssl_vserver", ("ciphername",)),
    _simple("ssl_vserver_ecccurve", "sslvserver_ecccurve_binding", "ssl_vserver", ("ecccurvename",)),
    _simple("ssl_profile_ecccurve", "sslprofile_ecccurve_binding", "ssl_profile", ("ecccurvename",)),
    _simple("ssl_cacertgroup_certkey", "sslcacertgroup_sslcertkey_binding", "ssl_cacertgroup", ("certkeyname",),
            ("crlcheck", "ocspcheck")),
    _simple("ssl_certkey_ocsp_responder", "sslcertkey_sslocspresponder_binding", "ssl_certkey",
            ("ocspresponder",), ("priority",)),
    # cache redirection
    Binding("cr_vserver_policy", "crvserver_crpolicy_binding", "cr_vserver", ("policyname",),
            ("policyname", "priority", "targetvserver", "hits"), shortcut="'<cr policy>'"),
    # network (NETSCALER_ALLOW_SYSTEM)
    _simple("vlan_interface", "vlan_interface_binding", "vlan", ("ifnum",), ("tagged",)),
    _simple("vlan_ip", "vlan_nsip_binding", "vlan", ("ipaddress",), ("netmask", "td"), required=("netmask",)),
    _simple("vlan_ip6", "vlan_nsip6_binding", "vlan", ("ipaddress",), ("td",)),
    _simple("channel_interface", "channel_interface_binding", "channel", ("ifnum",)),
    _simple("rnat_ip", "rnat_nsip_binding", "rnat", ("natip",)),
    _simple("traffic_domain_vlan", "nstrafficdomain_vlan_binding", "traffic_domain", ("vlan",)),
    _simple("ipset_ip", "ipset_nsip_binding", "ipset", ("ipaddress",)),
    _simple("ipset_ip6", "ipset_nsip6_binding", "ipset", ("ipaddress",)),
    _simple("vrid_interface", "vrid_interface_binding", "vrid", ("ifnum",)),
    # system (NETSCALER_ALLOW_SYSTEM)
    Binding("system_user_cmdpolicy", "systemuser_systemcmdpolicy_binding", "system_user", ("policyname",),
            ("policyname", "priority"), required=("priority",), shortcut="{'policyname': ..., 'priority': ...}"),
    Binding("system_group_cmdpolicy", "systemgroup_systemcmdpolicy_binding", "system_group", ("policyname",),
            ("policyname", "priority"), required=("priority",), shortcut="{'policyname': ..., 'priority': ...}"),
    _simple("system_group_user", "systemgroup_systemuser_binding", "system_group", ("username",)),
)}
BINDING_BY_RESOURCE = {b.resource: b for b in BINDINGS.values() if not b.link}


def binding_areas(b: Binding) -> tuple[str, ...]:
    """Every area a binding belongs to: its own and its parent's (both must be on)."""
    return tuple(a for a in (b.area, KINDS[b.parent].area if b.parent else "") if a)

# Row attributes that are internal bookkeeping, not configuration.
NOISE = frozenset({"stateflag", "__count", "_nextgenapiresource", "vserverid", "hashid", "serverid", "customserverid"})


def kind(name: str, *, stateful: bool = False, operation: str | None = None) -> Kind:
    raw = (name or "").strip().lower()
    k = KINDS.get(raw)
    if k is not None and not areas.enabled(k.area):
        raise ValueError(f"kind {raw!r} belongs to area '{k.area}', which is switched off on this server "
                         "(NETSCALER_DISABLED_AREAS / NETSCALER_AREAS).")
    ok = k is not None and (not stateful or k.state_field) and (operation is None or k.can(operation))
    if not ok:
        valid = [n for n, v in KINDS.items() if areas.enabled(v.area)
                 and (v.state_field or not stateful) and (operation is None or v.can(operation))]
        raise ValueError(f"kind must be one of {valid} (list_kinds describes them); got {name!r}.")
    return k


def binding(name: str) -> Binding:
    raw = (name or "").strip().lower()
    b = BINDINGS.get(raw)
    if b is not None and not areas.enabled(*binding_areas(b)):
        raise ValueError(f"binding {raw!r} belongs to area(s) {', '.join(binding_areas(b))}, switched off on "
                         "this server (NETSCALER_DISABLED_AREAS / NETSCALER_AREAS).")
    if b is None:
        valid = [n for n, v in BINDINGS.items() if areas.enabled(*binding_areas(v))]
        raise ValueError(f"binding must be one of {valid} (list_kinds describes them); got {name!r}.")
    return b


def mask(value: Any) -> Any:
    """A copy of a body / row / table with secret values replaced (booleans such as password=true stay)."""
    if isinstance(value, dict):
        return {k: ("***" if k.lower() in SECRET_ATTRS and isinstance(v, str) and v else mask(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v) for v in value]
    return value


def add_body(k: Kind, name: str, settings: dict[str, Any] | None) -> dict[str, Any]:
    """The NITRO body that adds object ``name``; checks what an add needs."""
    settings = dict(settings or {})
    if not (name or "").strip():
        raise ValueError("name is required.")
    if settings.pop(k.key, name) != name:
        raise ValueError(f"settings.{k.key} differs from name; leave it out.")
    missing = [a for a in k.required if settings.get(a) in (None, "", [])]
    if missing:
        raise ValueError(f"Adding a {k.name} needs {', '.join(missing)} in settings.")
    if k.one_of and sum(settings.get(a) not in (None, "") for a in k.one_of) != 1:
        raise ValueError(f"Adding a {k.name} needs exactly one of {', '.join(k.one_of)} in settings.")
    return {k.key: name, **settings}


def same_record(k: Kind, row: dict[str, Any], body: dict[str, Any]) -> bool:
    """Whether a live record of a multi kind is the one ``body`` describes (all multi attributes equal)."""
    return all(_norm(row.get(a)) == _norm(body.get(a)) for a in k.multi)


def _norm(value: Any) -> Any:
    if isinstance(value, list):
        return sorted(_norm(v) for v in value)
    return str(value).strip().lower() if value is not None else None


def update_plan(
    k: Kind, current: dict[str, Any], settings: dict[str, Any] | None, unset: list[str] | None
) -> tuple[dict[str, Any], dict[str, Any], list[str], dict[str, Any]]:
    """(attributes to set, attributes for the update action, attributes to unset, before/after table).

    Update-action attributes (a certificate's cert/key files) are always sent: the file behind an
    unchanged name may have been replaced.
    """
    settings = dict(settings or {})
    unset = list(dict.fromkeys(a.strip() for a in unset or [] if a and a.strip()))
    if k.key in settings or k.key in unset:
        raise ValueError(f"{k.key} identifies the {k.name}; renaming is not supported here.")
    if both := sorted(set(settings) & set(unset)):
        raise ValueError(f"{both} are both set and unset; pick one.")
    action = {a: v for a, v in settings.items() if a in k.update_action_attrs}
    if action and "cert" not in action:
        action["cert"] = current.get("cert")
    if action and "key" not in action and current.get("key"):
        action["key"] = current.get("key")
    changes = settings_changes({a: v for a, v in settings.items() if a not in k.update_action_attrs}, current)
    table = {a: {"before": current.get(a), "after": v} for a, v in changes.items()}
    table.update({a: {"before": current.get(a), "after": v, "via": "update (reload)"} for a, v in action.items()})
    table.update({a: {"before": current.get(a), "after": "(default)"} for a in unset})
    return changes, action, unset, mask(table)


def companions(
    k: Kind, changes: dict[str, Any], settings: dict[str, Any] | None, current: dict[str, Any], *, strict: bool = True
) -> dict[str, tuple[Any, str]]:
    """Attributes a set must send along with a changed one ({attr: (value, trigger)}), e.g. a limit
    identifier's mode with its limittype. The value comes from settings, else the live object; ``strict``
    refuses when neither has it (off in a batch preview, where the object may not exist yet)."""
    settings = settings or {}
    out: dict[str, tuple[Any, str]] = {}
    for trigger, attrs in k.set_with:
        if trigger not in changes:
            continue
        for attr in attrs:
            if attr in changes or attr in out:
                continue
            value = settings.get(attr, current.get(attr))
            if value in (None, ""):
                if strict:
                    raise ValueError(f"Changing {trigger} of a {k.name} needs {attr} as well; pass it in settings.")
                continue
            out[attr] = (value, trigger)
    return out


def _host_entry(value: str) -> dict[str, Any]:
    """'srv1:80' / '10.0.0.5:80' / '[fd00::5]:80' → servername or ip + port."""
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit() or not host:
        raise ValueError(f"A service group member is '<server or IP>:<port>' or an object; got {value!r}.")
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return {"servername": host, "port": int(port)}
    return {"ip": host, "port": int(port)}


def entry(b: Binding, raw: Any) -> dict[str, Any]:
    """A requested entry as NITRO attributes; a plain string is shorthand for the identity."""
    if isinstance(raw, str):
        if b.name == "service_group_member":
            return _host_entry(raw.strip())
        if b.required:
            raise ValueError(f"{b.name} entries need {', '.join(b.required)}: pass objects, e.g. "
                             f"{{{b.identity[0]!r}: ..., {b.required[0]!r}: ...}}.")
        return {b.identity[0]: raw.strip()}
    if not isinstance(raw, dict):
        raise ValueError(f"{b.name} entries are objects or {b.shortcut}; got {raw!r}.")
    out = {k: v for k, v in raw.items() if not b.parent_attr or k != b.parent_attr}
    if b.name == "service_group_member" and "servername" not in out and "ip" not in out:
        raise ValueError("A service group member needs servername or ip, and port.")
    if missing := [a for a in b.identity if a not in out and not (a == "servername" and "ip" in out)]:
        raise ValueError(f"{b.name} entry {raw!r} lacks {', '.join(missing)}.")
    return out


def removal(b: Binding, raw: Any) -> dict[str, Any]:
    """An entry to unbind: a plain string is the identity (no other attributes needed)."""
    if isinstance(raw, str) and b.name != "service_group_member":
        return {b.identity[0]: raw.strip()}
    return entry(b, raw) if not isinstance(raw, dict) else {
        k: v for k, v in raw.items() if not b.parent_attr or k != b.parent_attr}


def _same(a: Any, b: Any) -> bool:
    return str(a).strip().lower() == str(b).strip().lower()


def _set(value: Any) -> bool:
    return value not in (None, "", False) and str(value).lower() not in ("false", "no")


def identity(b: Binding, item: dict[str, Any]) -> dict[str, Any]:
    """The identifying attributes of an entry or a live row (a member's server may be given as ip)."""
    out = {}
    for attr in b.identity:
        value = item.get(attr)
        if value in (None, "") and attr == "servername":
            value = item.get("ip")
        out[attr] = value
    return out


def unbind_args(b: Binding, row: dict[str, Any]) -> dict[str, Any]:
    """What unbinding a live row needs: its identity plus the extra DELETE args it carries (bindpoint …)."""
    return {**identity(b, row), **{a: row[a] for a in b.delete_extra if _set(row.get(a))}}


def _ident_value(value: Any) -> str:
    """Identity values compared loosely: an unset flag equals false (a non-SNI binding has no snicert)."""
    if value in (None, "", False) or str(value).lower() in ("false", "no"):
        return ""
    return "true" if value is True else str(value).strip().lower()


def matches(b: Binding, row: dict[str, Any], item: dict[str, Any], *, partial: bool = False) -> bool:
    """Whether a live row is the entry ``item`` names; partial: only the identity attributes item gives."""
    wanted = identity(b, item)
    for attr, value in wanted.items():
        if partial and attr not in item and not (attr == "servername" and "ip" in item):
            continue
        candidates = [row.get(attr)] + ([row.get("ip")] if attr == "servername" else [])
        if not any(_ident_value(c) == _ident_value(value) for c in candidates):
            return False
    return True


def differences(b: Binding, row: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    """Requested attributes the live row shows with another value (attributes the row omits are not compared)."""
    skip = set(b.identity) | {"ip"} | ({b.parent_attr} if b.parent_attr else set())
    return {a: {"before": row[a], "after": v} for a, v in item.items()
            if a not in skip and a in row and not _same(row[a], v)}


def plan_bindings(
    b: Binding, rows: list[dict[str, Any]], add: list[dict[str, Any]], remove: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Ordered steps for change_bindings, each {op, entry, status[, unbind, changes]}.

    op is 'bind', 'rebind' (unbind + bind, for a changed weight/priority …), 'unbind', or None for an
    entry that needs nothing. Unbinds carry the live row's DELETE args. Order keeps traffic flowing: a
    single-entry replacement (CS default, certificate link) first, then new binds, then rebinds,
    unbinds last.
    """
    for a in add:
        if any(matches(b, a, r, partial=True) for r in remove):
            raise ValueError(f"{identity(b, a)} is in both add and remove.")
    replace, binds, rebinds, unbinds, nothing = [], [], [], [], []
    if b.single and len(add) > 1:
        raise ValueError(f"{b.name} holds one entry; add only one.")
    for item in add:
        found = [r for r in rows if matches(b, r, item)]
        if found:
            diff = differences(b, found[0], item)
            if diff:
                rebinds.append({"op": "rebind", "entry": item, "unbind": unbind_args(b, found[0]),
                                "status": "would rebind", "changes": diff})
            else:
                nothing.append({"op": None, "entry": item, "status": "already bound"})
            continue
        if b.single and rows:
            replace += [{"op": "unbind", "entry": unbind_args(b, r), "status": "would unbind (replaced)"}
                        for r in rows]
        (replace if b.single else binds).append({"op": "bind", "entry": item, "status": "would bind"})
    for item in remove:
        found = [r for r in rows if matches(b, r, item, partial=True)]
        if found:
            unbinds += [{"op": "unbind", "entry": unbind_args(b, r), "status": "would unbind"} for r in found]
        else:
            nothing.append({"op": None, "entry": item, "status": "not bound"})
    return replace + binds + rebinds + unbinds + nothing


def delete_args(b: Binding, item: dict[str, Any]) -> dict[str, Any]:
    """DELETE ?args= for one bound entry (a member added by IP carries the IP as its server name).

    Booleans go on the wire lower case (snicert:true), as NITRO expects.
    """
    return {k: (str(v).lower() if isinstance(v, bool) else v) for k, v in item.items() if v not in (None, "")}


def trim_row(row: dict[str, Any], fields: tuple[str, ...] | None, parent_attr: str) -> dict[str, Any]:
    """A bound row without bookkeeping; projected to ``fields`` when the binding is modelled."""
    if fields:
        return {f: row[f] for f in fields if f in row}
    return {k: v for k, v in row.items() if k not in NOISE and k != parent_attr}
