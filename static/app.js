/* Router monitor dashboard: polling, rendering, settings and SNMP tools. */
(function () {
  "use strict";

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  var state = {
    status: null,
    config: null,
    tab: "overview",
    refreshMs: 3000,
    wanRx: [],
    wanTx: [],
    hostSelection: null,
    hostHistory: null,
    historyIp: null,
    historyAt: 0,
    pollTimer: null,
    pollInFlight: false,
    lastStatusAt: 0
  };

  var QUICK_OIDS = [
    ["sysDescr", "1.3.6.1.2.1.1.1.0", false],
    ["sysName", "1.3.6.1.2.1.1.5.0", false],
    ["sysUpTime", "1.3.6.1.2.1.1.3.0", false],
    ["sysLocation", "1.3.6.1.2.1.1.6.0", false],
    ["interfaces", "1.3.6.1.2.1.2.2.1.2", true],
    ["interface names", "1.3.6.1.2.1.31.1.1.1.1", true],
    ["ARP table", "1.3.6.1.2.1.4.22.1.3", true],
    ["UCD CPU", "1.3.6.1.4.1.2021.11.50.0", false]
  ];

  /* ------------------------------------------------------------- utils */
  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function fmtRate(value) {
    if (value == null || !isFinite(value)) return "—";
    if (value >= 100) return value.toFixed(0);
    if (value >= 10) return value.toFixed(1);
    return value.toFixed(2);
  }

  function fmtUptime(seconds) {
    if (seconds == null) return "—";
    var sec = Math.max(0, Math.floor(seconds));
    var days = Math.floor(sec / 86400);
    var hours = Math.floor((sec % 86400) / 3600);
    var mins = Math.floor((sec % 3600) / 60);
    if (days) return days + "d " + hours + "h";
    if (hours) return hours + "h " + mins + "m";
    return mins + "m";
  }

  function fmtAge(seconds) {
    if (seconds == null) return "—";
    var sec = Math.max(0, Math.floor(seconds));
    if (sec < 60) return sec + "s";
    if (sec < 3600) return Math.floor(sec / 60) + "m";
    if (sec < 86400) return Math.floor(sec / 3600) + "h";
    return Math.floor(sec / 86400) + "d";
  }

  function relTime(ts) {
    if (!ts) return "—";
    return fmtAge(Date.now() / 1000 - ts) + " ago";
  }

  function fmtBytes(bytes) {
    if (bytes == null || !isFinite(bytes)) return "—";
    var units = ["B", "KB", "MB", "GB", "TB", "PB"];
    var value = Number(bytes);
    var index = 0;
    while (value >= 1024 && index < units.length - 1) {
      value /= 1024;
      index += 1;
    }
    return (value >= 100 ? value.toFixed(0) : value.toFixed(1)) + " " + units[index];
  }

  function ipValue(ip) {
    return String(ip || "").split(".").reduce(function (acc, part) {
      var num = parseInt(part, 10);
      return acc * 256 + (isNaN(num) ? 0 : num);
    }, 0);
  }

  function dot(kind) {
    return '<span class="dot-status ' + kind + '"></span>';
  }

  /* ---------------------------------------------------------- navigation */
  function setTab(tab) {
    state.tab = tab;
    $$("#nav button").forEach(function (button) {
      button.classList.toggle("active", button.dataset.tab === tab);
    });
    $$(".pane").forEach(function (pane) {
      pane.classList.toggle("active", pane.id === "pane-" + tab);
    });
    if (state.tab === "settings" && state.config) {
      if (!state.settingsDirty) populateSettings(state.config);
      toggleVersionBlocks();
    }
    if (state.tab === "tools") updateSetState();
    if (state.status) renderAll();
    window.scrollTo({ top: 0 });
  }

  /* ------------------------------------------------------------- polling */
  function schedulePoll() {
    clearTimeout(state.pollTimer);
    if (document.hidden) return;
    state.pollTimer = setTimeout(pollStatus, Math.max(1000, state.refreshMs));
  }

  async function pollStatus() {
    if (state.pollInFlight) return;
    state.pollInFlight = true;
    try {
      var response = await fetch("/api/status", { cache: "no-store" });
      var data = await response.json().catch(function () { return {}; });
      if (!response.ok) {
        throw new Error(data.error || "HTTP " + response.status);
      }
      state.status = data;
      state.lastStatusAt = Date.now();
      if (data.web && data.web.refresh_ms) state.refreshMs = data.web.refresh_ms;
      trackSeries(data);
      renderAll();
      if (data.error) {
        showBanner("Polling problem: " + data.error + " — showing the last good data.", "info");
      } else if (!data.ok) {
        showBanner("Monitor is starting or unreachable.", "info");
      } else {
        showBanner(null);
      }
    } catch (error) {
      showBanner("Cannot reach the monitor: " + error.message + " — retrying.");
    } finally {
      state.pollInFlight = false;
      schedulePoll();
    }
  }

  function showBanner(text, kind) {
    var el = $("#connBanner");
    if (!text) {
      el.hidden = true;
      el.textContent = "";
      return;
    }
    el.hidden = false;
    el.className = "banner" + (kind === "info" ? " info" : "");
    el.textContent = text;
  }

  function trackSeries(data) {
    var rx = data.wan ? data.wan.rx_mbps : null;
    var tx = data.wan ? data.wan.tx_mbps : null;
    if (rx != null) state.wanRx.push(rx);
    if (tx != null) state.wanTx.push(tx);
    if (state.wanRx.length > 48) state.wanRx.shift();
    if (state.wanTx.length > 48) state.wanTx.shift();
  }

  /* -------------------------------------------------------------- render */
  function renderAll() {
    var data = state.status;
    if (!data) return;
    renderTop(data);
    renderRail(data);
    if (state.tab === "overview") renderOverview(data);
    if (state.tab === "hosts") renderHosts(data);
    if (state.tab === "flows") renderFlows(data);
    if (state.tab === "events") renderEvents(data);
    if (state.tab === "settings") renderSettingsHints(data);
    if (state.tab === "tools") renderToolsMeta(data);
  }

  function renderTop(data) {
    $("#siteName").textContent = data.site || "Router Monitor";
    var router = data.router || {};
    var snmp = data.snmp || {};
    var parts = [];
    parts.push(esc(router.name || "Router"));
    parts.push(esc((router.ip || "—") + (router.port && router.port !== 161 ? ":" + router.port : "")));
    if (router.lan_cidr) parts.push("LAN " + esc(router.lan_cidr));
    parts.push("SNMP v" + esc(snmp.version || "?"));
    $("#routerLine").innerHTML = parts.join('<span class="sep">·</span>');

    var chips = [];
    var snmpUp = snmp.ok;
    chips.push(
      '<span class="chip"><span class="dot ' + (snmpUp ? "ok" : "bad") + '"></span>SNMP v' +
      esc(snmp.version || "?") + " <strong>" + esc(snmp.ms != null ? snmp.ms + " ms" : "—") + "</strong></span>"
    );
    var system = data.system || {};
    chips.push('<span class="chip">Uptime <strong>' + esc(fmtUptime(system.uptime_s)) + "</strong></span>");
    var traps = (data.sources && data.sources.traps) || {};
    if (traps.enabled) {
      chips.push(
        '<span class="chip"><span class="dot ' + (traps.listening ? "ok" : "bad") + '"></span>Traps <strong>' +
        esc(traps.count || 0) + "</strong></span>"
      );
    }
    if (snmp.allow_set) chips.push('<span class="chip"><span class="dot warn"></span>SET enabled</span>');
    if (data.stale_s != null && data.stale_s > Math.max(10, (state.refreshMs / 1000) * 3)) {
      chips.push('<span class="chip"><span class="dot bad"></span>Stale ' + esc(fmtAge(data.stale_s)) + "</span>");
    }
    $("#topChips").innerHTML = chips.join("");
  }

  function setRailDot(name, kind) {
    var node = $('#railStatus .dot-status[data-src="' + name + '"]');
    if (node) node.className = "dot-status " + kind;
  }

  function renderRail(data) {
    var sources = data.sources || {};
    var snmp = data.snmp || {};
    setRailDot("snmp", snmp.ok ? "up" : "down");
    $("#railSnmp").textContent = snmp.ok ? (snmp.ms != null ? snmp.ms + " ms" : "ok") : "error";

    var dns = sources.dns || {};
    setRailDot("dns", dns.enabled ? (dns.ok ? "up" : "unknown") : "down");
    $("#railDns").textContent = dns.enabled ? (dns.cached || 0) + " names" : "off";

    var flows = sources.flows || {};
    setRailDot("flows", flows.enabled ? (flows.ok ? "up" : "down") : "down");
    $("#railFlows").textContent = flows.enabled ? (flows.ok ? (flows.flows || 0) + " flows" : "error") : "off";

    var traps = sources.traps || {};
    setRailDot("traps", traps.enabled ? (traps.listening ? "up" : "down") : "down");
    $("#railTraps").textContent = traps.enabled ? String(traps.count || 0) : "off";
  }

  function renderOverview(data) {
    var wan = data.wan || {};
    var totals = data.totals || {};
    var system = data.system || {};
    var counters = data.counters || {};
    var sources = data.sources || {};

    $("#wanRx").textContent = fmtRate(wan.rx_mbps);
    $("#wanTx").textContent = fmtRate(wan.tx_mbps);
    $("#wanRxSub").textContent = wan.name ? "via " + wan.name : (wan.role_source === "none" ? "no WAN interface matched" : "waiting for samples");
    $("#wanTxSub").textContent = wan.speed_mbps ? "link " + wan.speed_mbps + " Mbps · " + (wan.oper || "?") : (wan.oper || "no link data");
    var pill = $("#wanPill");
    if (wan.name) {
      pill.className = "pill " + (wan.oper === "up" ? "ok" : "warn");
      pill.textContent = wan.oper === "up" ? "up" : (wan.oper || "unknown");
    } else {
      pill.className = "pill warn";
      pill.textContent = "unmapped";
    }
    if (window.Spark) {
      window.Spark.draw($("#sparkWanRx"), [{ values: state.wanRx, color: "#38d39f", fill: true }]);
      window.Spark.draw($("#sparkWanTx"), [{ values: state.wanTx, color: "#5aa9ff", fill: true }]);
    }

    $("#kpiHosts").textContent = totals.hosts != null ? totals.hosts : "—";
    $("#kpiHostsSub").textContent =
      (totals.named || 0) + " named · " + (totals.unnamed || 0) + " unnamed";
    var flowsSource = sources.flows || {};
    $("#kpiConns").textContent = flowsSource.enabled ? (totals.conns != null ? totals.conns : "—") : "—";
    $("#kpiConnsSub").textContent = flowsSource.enabled
      ? ((totals.flows || 0) + " in table")
      : "SNMP-only · enable SSH";
    $("#kpiUptime").textContent = fmtUptime(system.uptime_s);
    var cpu = counters.cpu_pct;
    var mem = counters.mem_used_pct;
    if (cpu != null || mem != null) {
      $("#kpiRouterSub").textContent =
        (cpu != null ? "CPU " + cpu + "%" : "") +
        (cpu != null && mem != null ? " · " : "") +
        (mem != null ? "MEM " + mem + "%" : "");
    } else {
      $("#kpiRouterSub").textContent = "poll " + (data.poll_ms != null ? data.poll_ms + " ms" : "—");
    }

    renderInterfaces(data);
    renderSources(data);
    renderRouterMeta(data);
    renderTopTalkers(data);
    renderOverviewAlerts(data);
  }

  function renderInterfaces(data) {
    var interfaces = data.interfaces || [];
    var body = $("#ifBody");
    $("#ifCount").textContent = interfaces.length ? interfaces.length + " ports" : "";
    if (!interfaces.length) {
      body.innerHTML = '<tr class="empty"><td colspan="7">No interfaces returned. Check SNMP access and version.</td></tr>';
      return;
    }
    var maxRate = 0;
    interfaces.forEach(function (iface) {
      maxRate = Math.max(maxRate, iface.rx_mbps || 0, iface.tx_mbps || 0);
    });
    body.innerHTML = interfaces.map(function (iface) {
      var role = "";
      if (iface.role === "wan") role = '<span class="tag wan">WAN</span>';
      else if (iface.role === "lan") role = '<span class="tag lan">LAN</span>';
      var rxBar = maxRate ? Math.min(100, ((iface.rx_mbps || 0) / maxRate) * 100) : 0;
      var txBar = maxRate ? Math.min(100, ((iface.tx_mbps || 0) / maxRate) * 100) : 0;
      return "<tr>" +
        "<td>" + dot(iface.oper === "up" ? "up" : "down") + "</td>" +
        '<td><div class="device"><strong>' + esc(iface.name) + "</strong>" +
        (iface.descr && iface.descr !== iface.name ? "<span>" + esc(iface.descr) + "</span>" : "") +
        "</div></td>" +
        "<td>" + (role || '<span class="muted">—</span>') + "</td>" +
        '<td class="muted small">' + esc(iface.type_label || "") + "</td>" +
        '<td class="num">' + (iface.speed_mbps ? esc(iface.speed_mbps) + " M" : "—") + "</td>" +
        '<td class="num">' + fmtRate(iface.rx_mbps) + '<div class="ratebar"><i style="width:' + rxBar + '%"></i></div></td>' +
        '<td class="num">' + fmtRate(iface.tx_mbps) + '<div class="ratebar"><i style="width:' + txBar + '%"></i></div></td>' +
        "</tr>";
    }).join("");
  }

  function renderSources(data) {
    var sources = data.sources || {};
    var snmp = data.snmp || {};
    var dns = sources.dns || {};
    var flows = sources.flows || {};
    var traps = sources.traps || {};
    var rows = [];

    rows.push(
      '<div class="source"><div><div class="name">' + dot(snmp.ok ? "up" : "down") + "SNMP</div>" +
      '<div class="detail">v' + esc(snmp.version || "?") + " · " +
      (snmp.ms != null ? esc(snmp.ms) + " ms" : "—") + "</div></div>" +
      '<div class="state ' + (snmp.ok ? "muted" : "") + '">' + (snmp.ok ? "healthy" : esc(snmp.error || "error")) + "</div></div>"
    );

    rows.push(
      '<div class="source"><div><div class="name">' + dot(dns.enabled ? (dns.ok ? "up" : "unknown") : "down") + "Name resolution</div>" +
      '<div class="detail">' + esc(dns.cached || 0) + " cached" +
      (dns.mdns_found ? " · " + esc(dns.mdns_found) + " via mDNS" : "") +
      (dns.servers && dns.servers.length ? " · " + esc(dns.servers.join(", ")) : " · router DNS") + "</div></div>" +
      '<div class="state muted">' + (dns.enabled ? "on" : "off") + "</div></div>"
    );

    var flowState = !flows.enabled ? "off" : (flows.ok ? "healthy" : esc(flows.error || "error"));
    rows.push(
      '<div class="source"><div><div class="name">' + dot(flows.enabled ? (flows.ok ? "up" : "down") : "down") + "Flow visibility</div>" +
      '<div class="detail">' + (flows.enabled
        ? esc(flows.flows || 0) + " flows · per-flow bytes: " + (flows.per_flow_counters ? "yes" : "no")
        : "SNMP-only · enable SSH flows in Settings") + "</div></div>" +
      '<div class="state muted">' + flowState + "</div></div>"
    );

    rows.push(
      '<div class="source"><div><div class="name">' + dot(traps.enabled ? (traps.listening ? "up" : "down") : "down") + "Traps</div>" +
      '<div class="detail">' + (traps.enabled
        ? "UDP " + esc(traps.port || "—") + " · " + esc(traps.count || 0) + " received"
        : "receiver disabled") + "</div></div>" +
      '<div class="state muted">' + (traps.enabled ? (traps.listening ? "listening" : esc(traps.error || "stopped")) : "off") + "</div></div>"
    );

    $("#sourceList").innerHTML = rows.join("");
  }

  function renderRouterMeta(data) {
    var router = data.router || {};
    var system = data.system || {};
    var snmp = data.snmp || {};
    var rows = [
      ["Router", esc(router.name || "—")],
      ["Address", esc(router.ip || "—") + (router.port ? ":" + esc(router.port) : "")],
      ["LAN", esc(router.lan_cidr || "—")],
      ["System", esc((system.descr || "—").slice(0, 110))],
      ["Location", esc(system.location || "—")],
      ["Polling", "v" + esc(snmp.version || "?") + " · " + esc(data.poll_ms != null ? data.poll_ms + " ms" : "—")],
      ["SNMP SET", snmp.allow_set ? '<span style="color:var(--warn)">enabled</span>' : "disabled"]
    ];
    $("#routerMeta").innerHTML = rows.map(function (row) {
      return "<dt>" + row[0] + "</dt><dd>" + row[1] + "</dd>";
    }).join("");
  }

  function renderTopTalkers(data) {
    var hosts = (data.hosts || []).slice(0, 8);
    var el = $("#topTalkers");
    if (!hosts.length) {
      el.innerHTML = '<div class="skeleton">No hosts discovered in the LAN subnet yet.</div>';
      return;
    }
    var max = 0;
    hosts.forEach(function (host) { max = Math.max(max, host.total_mbps || 0); });
    var anyRate = (data.sources && data.sources.flows && data.sources.flows.enabled) && max > 0;
    el.innerHTML = hosts.map(function (host, index) {
      var width = max ? Math.max(2, (host.total_mbps / max) * 100) : 0;
      var value = anyRate
        ? "↓ " + fmtRate(host.rx_mbps) + '<small>↑ ' + fmtRate(host.tx_mbps) + "</small>"
        : (host.conns ? host.conns + '<small>conns</small>' : "—");
      var bottom = anyRate ? "Mbps" : "no rate data";
      return '<div class="talker" data-host="' + esc(host.ip) + '">' +
        '<div class="rank">' + (index + 1) + "</div>" +
        '<div class="who"><strong>' + (host.name ? esc(host.name) : '<span class="muted">Unknown device</span>') + "</strong>" +
        "<span>" + esc(host.ip) + (host.app ? " · " + esc(host.app) : "") + "</span>" +
        '<div class="bar"><i style="width:' + width + '%"></i></div>' +
        '<span class="faint" style="font-size:9.5px;letter-spacing:.06em;text-transform:uppercase">' + bottom + "</span></div>" +
        '<div class="val">' + value + "</div>" +
        "</div>";
    }).join("");
  }

  function renderEventsInto(el, events, kind) {
    if (!events.length) {
      el.innerHTML = '<div class="skeleton">' +
        (kind === "traps" ? "No traps received yet." : "No alerts recorded.") + "</div>";
      return;
    }
    el.innerHTML = events.map(function (event) {
      if (kind === "traps") {
        var location = event.src ? "from " + esc(event.src) : "unknown source";
        return '<div class="event info"><span class="sev"></span><div class="body">' +
          '<div class="title">' + esc(event.message || "Trap") + " <span class=\"muted\">" + location + "</span></div>" +
          '<div class="meta">' + esc(event.oid || "—") + " · " + relTime(event.ts) + "</div>" +
          "</div></div>";
      }
      var severity = ["info", "warning", "critical"].indexOf(event.severity) >= 0 ? event.severity : "info";
      var who = event.name ? esc(event.name) + (event.ip ? " · " + esc(event.ip) : "") : (event.ip ? esc(event.ip) : "");
      return '<div class="event ' + severity + '"><span class="sev"></span><div class="body">' +
        '<div class="title">' + esc(event.detail || event.reason || "Alert") + "</div>" +
        '<div class="meta">' + esc(event.reason || "") + (who ? " · " + who : "") + " · " + relTime(event.ts) + "</div>" +
        "</div></div>";
    }).join("");
  }

  function renderOverviewAlerts(data) {
    renderEventsInto($("#overviewAlerts"), (data.alerts || []).slice(0, 6), "alerts");
  }

  /* --------------------------------------------------------------- hosts */
  function currentHosts() {
    var data = state.status || {};
    return data.hosts || [];
  }

  function hostFilteredSorted() {
    var query = ($("#hostSearch").value || "").toLowerCase().trim();
    var sort = $("#hostSort").value;
    var hosts = currentHosts().filter(function (host) {
      if (!query) return true;
      var haystack = [
        host.name, host.ip, host.mac, host.app,
        (host.apps || []).map(function (app) { return app.name; }).join(" ")
      ].join(" ").toLowerCase();
      return haystack.indexOf(query) >= 0;
    });
    hosts.sort(function (a, b) {
      if (sort === "conns") return (b.conns || 0) - (a.conns || 0);
      if (sort === "name") return String(a.name || "~").localeCompare(String(b.name || "~"));
      if (sort === "ip") return ipValue(a.ip) - ipValue(b.ip);
      return (b.total_mbps || 0) - (a.total_mbps || 0) || (b.conns || 0) - (a.conns || 0);
    });
    return hosts;
  }

  function renderHosts(data) {
    var hosts = hostFilteredSorted();
    var body = $("#hostBody");
    var totals = data.totals || {};
    var hint = $("#namingHint");
    if (totals.unnamed > 0) {
      hint.hidden = false;
      hint.innerHTML =
        "<strong>" + esc(totals.unnamed) + " of " + esc(totals.hosts) +
        " devices have no name.</strong> SNMP only reports IP and MAC. Names come from DHCP leases (SSH flow collection), " +
        "mDNS/Bonjour, DNS PTR, NetBIOS and manual aliases. <a data-goto=\"settings\">Add aliases in Settings</a>.";
    } else {
      hint.hidden = true;
    }

    if (!hosts.length) {
      var all = currentHosts();
      body.innerHTML = all.length
        ? '<tr class="empty"><td colspan="8">No devices match this filter.</td></tr>'
        : '<tr class="empty"><td colspan="8">No devices in LAN subnet — check LAN CIDR in Settings. SNMP-only mode lists ARP entries; SSH flow collection adds connection counts and apps.</td></tr>';
      $("#hostDetail").hidden = true;
      return;
    }

    body.innerHTML = hosts.map(function (host) {
      var apps = host.apps || [];
      var appTag = apps.length ? '<span class="tag app">' + esc(apps[0].name) + "</span>" : '<span class="muted">—</span>';
      var jobs = apps.slice(0, 3).map(function (app) { return esc(app.name); }).join(", ");
      var rowClass = state.hostSelection === host.ip ? "sel click" : "click";
      return '<tr class="' + rowClass + '" data-host="' + esc(host.ip) + '">' +
        '<td><div class="device"><strong>' +
        (host.name ? esc(host.name) : '<span class="unknown">Unknown device</span>') +
        (host.new ? ' <span class="tag new">new</span>' : "") +
        "</strong>" + (jobs ? "<span>" + jobs + "</span>" : "") + "</div></td>" +
        '<td class="mono">' + esc(host.ip) + "</td>" +
        '<td class="mono muted small">' + (host.mac ? esc(host.mac) : "—") + "</td>" +
        '<td class="num">' + fmtRate(host.rx_mbps) + "</td>" +
        '<td class="num">' + fmtRate(host.tx_mbps) + "</td>" +
        '<td class="num">' + (host.conns ? esc(host.conns) : "—") + "</td>" +
        "<td>" + appTag + "</td>" +
        '<td class="muted small">' + (host.first_seen ? relTime(host.first_seen) : "—") + "</td>" +
        "</tr>";
    }).join("");

    if (state.hostSelection) {
      var selected = currentHosts().filter(function (host) { return host.ip === state.hostSelection; })[0];
      if (selected) {
        fetchHostHistory(state.hostSelection);
      } else {
        state.hostSelection = null;
        $("#hostDetail").hidden = true;
      }
    }
  }

  async function fetchHostHistory(ip) {
    var now = Date.now();
    if (state.historyIp === ip && now - state.historyAt < 8000) {
      renderHostDetail();
      return;
    }
    state.historyIp = ip;
    state.historyAt = now;
    try {
      var response = await fetch("/api/host/" + encodeURIComponent(ip) + "/history?minutes=60", { cache: "no-store" });
      var data = await response.json();
      if (state.hostSelection !== ip) return;
      state.hostHistory = data.samples || [];
      renderHostDetail();
    } catch (error) {
      /* keep the previous chart */
    }
  }

  function renderHostDetail() {
    var ip = state.hostSelection;
    if (!ip) return;
    var host = currentHosts().filter(function (item) { return item.ip === ip; })[0] || { ip: ip };
    var card = $("#hostDetail");
    card.hidden = false;
    $("#hostDetailTitle").textContent = host.name || "Unknown device";
    var meta = [host.ip];
    if (host.mac) meta.push(host.mac);
    if (host.conns) meta.push(host.conns + " conns");
    var samples = state.hostHistory || [];
    if (samples.length) {
      var last = samples[samples.length - 1];
      meta.push("last ↓ " + fmtRate(last.rx) + " · ↑ " + fmtRate(last.tx) + " Mbps");
      meta.push(samples.length + " points / 60 min");
    } else {
      meta.push("history builds at the history interval");
    }
    $("#hostDetailMeta").textContent = meta.join(" · ");
    if (!window.Spark) return;
    window.Spark.draw($("#sparkHost"), [
      { values: samples.map(function (sample) { return sample.rx; }), color: "#38d39f", fill: true },
      { values: samples.map(function (sample) { return sample.tx; }), color: "#5aa9ff" }
    ]);
  }

  /* --------------------------------------------------------------- flows */
  function renderFlows(data) {
    var sources = data.sources || {};
    var flows = data.flows || [];
    var ssh = sources.flows || {};
    var hint = $("#flowHint");
    var tableBody = $("#flowBody");

    if (!ssh.enabled) {
      hint.hidden = false;
      hint.innerHTML =
        "SNMP cannot see individual connections. <a data-goto=\"settings\">Enable SSH flow collection</a> " +
        "to read the router's connection table (source, destination, ports, per-host rates and inferred apps).";
    } else if (!ssh.ok) {
      hint.hidden = false;
      hint.innerHTML = "SSH flow collection is enabled but failing: " + esc(ssh.error || "unknown error") +
        ". <a data-goto=\"settings\">Check SSH settings</a>.";
    } else {
      hint.hidden = true;
    }

    var query = ($("#flowSearch").value || "").toLowerCase().trim();
    var filtered = flows.filter(function (flow) {
      if (!query) return true;
      return [flow.src, flow.src_name, flow.dst, flow.dst_name, flow.app, flow.category, flow.dport, flow.proto]
        .join(" ").toLowerCase().indexOf(query) >= 0;
    });
    $("#flowCount").textContent = flows.length
      ? (query ? filtered.length + " of " + flows.length : flows.length + " flows")
      : "";

    if (!filtered.length) {
      tableBody.innerHTML = '<tr class="empty"><td colspan="7">' +
        (flows.length ? "No connections match this filter." : "No connection data yet.") + "</td></tr>";
      return;
    }

    tableBody.innerHTML = filtered.map(function (flow) {
      var src = flow.src_name
        ? '<div class="device"><strong>' + esc(flow.src_name) + "</strong><span>" + esc(flow.src) + "</span></div>"
        : '<div class="device"><strong class="mono">' + esc(flow.src) + "</strong></div>";
      var dstName = flow.dst_name
        ? '<div class="device"><strong>' + esc(flow.dst_name) + "</strong><span>" + esc(flow.dst) + ":" + esc(flow.dport || "—") + "</span></div>"
        : '<div class="device"><strong class="mono">' + esc(flow.dst) + "</strong><span>:" + esc(flow.dport || "—") + "</span></div>";
      var appLabel = flow.app || "Unknown";
      return "<tr>" +
        "<td>" + src + "</td>" +
        "<td>" + dstName + "</td>" +
        '<td><span class="tag app">' + esc(appLabel) + "</span></td>" +
        '<td class="mono small">' + esc(flow.proto || "—") + (flow.sport ? " :" + esc(flow.sport) : "") + "</td>" +
        '<td class="small muted">' + esc(flow.state || "—") + "</td>" +
        '<td class="num muted">' + (flow.age_s != null ? fmtAge(flow.age_s) : "—") + "</td>" +
        '<td class="num">' + fmtBytes(flow.bytes) + "</td>" +
        "</tr>";
    }).join("");
  }

  /* -------------------------------------------------------------- events */
  function renderEvents(data) {
    var alerts = data.alerts || [];
    var traps = data.traps || [];
    $("#alertCount").textContent = alerts.length ? alerts.length + " recent" : "";
    $("#trapCount").textContent = traps.length ? traps.length + " recent" : "";
    renderEventsInto($("#alertList"), alerts, "alerts");
    renderEventsInto($("#trapList"), traps, "traps");
  }

  /* ------------------------------------------------------------ settings */
  function setValue(id, value) {
    var el = $("#" + id);
    if (el) el.value = value == null ? "" : value;
  }

  function setChecked(id, value) {
    var el = $("#" + id);
    if (el) el.checked = !!value;
  }

  function populateSettings(config) {
    var router = config.router || {};
    var snmp = router.snmp || {};
    var v3 = snmp.v3 || {};
    var dns = config.dns || {};
    var traps = config.traps || {};
    var thresholds = config.thresholds || {};
    var ssh = config.ssh_flows || {};
    var web = config.web || {};
    var ui = config.ui || {};

    setValue("siteNameInput", (config.site || {}).name);
    setValue("routerNameInput", router.name);
    setValue("routerIp", router.ip);
    setValue("snmpPort", router.port);
    setValue("lanCidr", config.lan_cidr);
    setValue("wanIf", router.wan_if);
    setValue("wanIfName", router.wan_if_name);
    setValue("lanIf", router.lan_if);
    setValue("lanIfName", router.lan_if_name);

    setValue("snmpVersion", snmp.version);
    setValue("snmpTimeout", snmp.timeout);
    setValue("snmpRetries", snmp.retries);
    setChecked("allowSet", snmp.allow_set);

    setValue("communityGet", "");
    setValue("communitySet", "");
    $("#communityGet").placeholder = snmp.community_get_set ? "stored — leave blank to keep" : "public / private";
    $("#communitySet").placeholder = snmp.community_set_set ? "stored — leave blank to keep" : "optional write community";
    $("#communityGetHelp").textContent = snmp.community_get_set ? "A read community is stored." : "Required for v1 / v2c.";
    $("#communitySetHelp").textContent = snmp.community_set_set ? "A write community is stored." : "Used only when SET is enabled.";

    setValue("v3User", v3.username);
    setValue("v3Level", v3.level || "authPriv");
    setValue("v3AuthProto", v3.auth_protocol || "SHA");
    setValue("v3PrivProto", v3.priv_protocol || "AES");
    setValue("v3Context", v3.context);
    setValue("v3AuthPass", "");
    setValue("v3PrivPass", "");
    $("#v3AuthPass").placeholder = v3.auth_password_set ? "stored — leave blank to keep" : "";
    $("#v3PrivPass").placeholder = v3.priv_password_set ? "stored — leave blank to keep" : "";
    $("#v3AuthHelp").textContent = v3.auth_password_set ? "An auth password is stored." : "";
    $("#v3PrivHelp").textContent = v3.priv_password_set ? "A privacy password is stored." : "";

    setValue("pollInterval", config.poll_interval);
    setValue("historyInterval", config.history_interval);
    setValue("retentionHours", config.retention_hours);

    setChecked("dnsEnabled", dns.enabled);
    setChecked("dnsMdns", dns.mdns);
    setChecked("dnsNbns", dns.nbns);
    setValue("dnsServers", (dns.servers || []).join(", "));
    setValue("dnsFallback", (dns.fallback || []).join(", "));
    setValue("dnsTimeout", dns.timeout);
    setValue("dnsTtl", dns.cache_ttl);

    var aliasLines = [];
    var aliases = config.aliases || {};
    Object.keys(aliases).sort(function (a, b) { return ipValue(a) - ipValue(b); }).forEach(function (ip) {
      aliasLines.push(ip + " = " + aliases[ip]);
    });
    setValue("aliasesInput", aliasLines.join("\n"));

    setChecked("trapsEnabled", traps.enabled);
    setValue("trapPort", traps.listen_port);

    setValue("wanWarn", thresholds.wan_mbps_warn);
    setValue("wanCrit", thresholds.wan_mbps_crit);
    setValue("hostWarn", thresholds.host_mbps_warn);
    setValue("hostCrit", thresholds.host_mbps_crit);
    setValue("connsWarn", thresholds.host_conns_warn);
    setValue("alertCooldown", thresholds.alert_cooldown_s);

    setChecked("sshEnabled", ssh.enabled);
    setValue("sshPort", ssh.port);
    setValue("sshUser", ssh.username);
    setValue("sshPass", "");
    $("#sshPass").placeholder = ssh.password_set ? "stored — leave blank to keep" : "";
    $("#sshPassHelp").textContent = ssh.password_set ? "A password is stored." : "";

    setValue("webHost", web.host);
    setValue("webPort", web.port);
    setValue("refreshMs", web.refresh_ms);
    setValue("maxFlows", ui.max_flows);
    setValue("maxHosts", ui.max_hosts);

    state.settingsDirty = false;
    toggleVersionBlocks();
  }

  function toggleVersionBlocks() {
    var version = ($("#snmpVersion").value || "2c").toLowerCase();
    $("#communityBlock").style.display = version === "3" ? "none" : "";
    $("#v3Block").style.display = version === "3" ? "" : "none";
  }

  function readVal(id) {
    var el = $("#" + id);
    return el ? String(el.value || "").trim() : "";
  }

  function readNum(id, fallback) {
    var value = Number(readVal(id));
    return isFinite(value) ? value : fallback;
  }

  function readChecked(id) {
    var el = $("#" + id);
    return !!(el && el.checked);
  }

  function readList(id) {
    return readVal(id).split(",").map(function (item) { return item.trim(); }).filter(Boolean);
  }

  function parseAliases(text) {
    var aliases = {};
    String(text || "").split(/\r?\n/).forEach(function (line) {
      line = line.trim();
      if (!line || line.charAt(0) === "#") return;
      var parts = line.split(/\s*=\s*/);
      if (parts.length < 2) {
        var space = line.indexOf(" ");
        if (space < 1) return;
        parts = [line.slice(0, space), line.slice(space + 1).trim()];
      }
      var ip = parts[0].trim();
      var name = parts.slice(1).join(" = ").trim();
      if (ip && name) aliases[ip] = name;
    });
    return aliases;
  }

  function buildSnmpPayload() {
    var snmp = {
      version: readVal("snmpVersion") || "2c",
      timeout: readNum("snmpTimeout", 2),
      retries: readNum("snmpRetries", 1),
      community_get: readVal("communityGet"),
      community_set: readVal("communitySet"),
      allow_set: readChecked("allowSet"),
      v3: {
        username: readVal("v3User"),
        level: readVal("v3Level") || "authPriv",
        auth_protocol: readVal("v3AuthProto") || "SHA",
        auth_password: readVal("v3AuthPass"),
        priv_protocol: readVal("v3PrivProto") || "AES",
        priv_password: readVal("v3PrivPass"),
        context: readVal("v3Context")
      }
    };
    return snmp;
  }

  function buildTestPayload() {
    return {
      ip: readVal("routerIp"),
      port: readNum("snmpPort", 161),
      snmp: buildSnmpPayload()
    };
  }

  function collectSettings() {
    return {
      site: { name: readVal("siteNameInput") || "My Network" },
      router: {
        name: readVal("routerNameInput") || "Router",
        ip: readVal("routerIp"),
        port: readNum("snmpPort", 161),
        snmp: buildSnmpPayload(),
        wan_if: readNum("wanIf", 0),
        lan_if: readNum("lanIf", 0),
        wan_if_name: readVal("wanIfName"),
        lan_if_name: readVal("lanIfName")
      },
      lan_cidr: readVal("lanCidr"),
      aliases: parseAliases(readVal("aliasesInput")),
      poll_interval: readNum("pollInterval", 5),
      history_interval: readNum("historyInterval", 15),
      retention_hours: readNum("retentionHours", 24),
      dns: {
        enabled: readChecked("dnsEnabled"),
        mdns: readChecked("dnsMdns"),
        nbns: readChecked("dnsNbns"),
        servers: readList("dnsServers"),
        fallback: readList("dnsFallback"),
        timeout: readNum("dnsTimeout", 2),
        cache_ttl: readNum("dnsTtl", 900)
      },
      traps: {
        enabled: readChecked("trapsEnabled"),
        listen_port: readNum("trapPort", 1162)
      },
      thresholds: {
        wan_mbps_warn: readNum("wanWarn", 50),
        wan_mbps_crit: readNum("wanCrit", 100),
        host_mbps_warn: readNum("hostWarn", 20),
        host_mbps_crit: readNum("hostCrit", 50),
        host_conns_warn: readNum("connsWarn", 200),
        alert_cooldown_s: readNum("alertCooldown", 300)
      },
      ssh_flows: {
        enabled: readChecked("sshEnabled"),
        port: readNum("sshPort", 22),
        username: readVal("sshUser"),
        password: readVal("sshPass")
      },
      web: {
        host: readVal("webHost") || "0.0.0.0",
        port: readNum("webPort", 7788),
        refresh_ms: readNum("refreshMs", 3000)
      },
      ui: {
        max_flows: readNum("maxFlows", 150),
        max_hosts: readNum("maxHosts", 200)
      }
    };
  }

  async function loadConfig() {
    try {
      var response = await fetch("/api/config", { cache: "no-store" });
      var data = await response.json();
      if (data.ok && data.config) {
        state.config = data.config;
        populateSettings(data.config);
      }
    } catch (error) {
      showBanner("Could not load configuration: " + error.message);
    }
  }

  function renderSettingsHints(data) {
    var interfaces = data.interfaces || [];
    var hint = $("#ifHint");
    if (interfaces.length) {
      hint.textContent = "Detected: " + interfaces.map(function (iface) {
        return iface.index + " = " + iface.name;
      }).join(" · ");
    } else {
      hint.textContent = "No interfaces detected yet. Check SNMP access in the panel above.";
    }
    var setPill = $("#setState");
    var allow = !!(data.snmp && data.snmp.allow_set);
    setPill.textContent = allow ? "armed" : "disabled";
    setPill.className = "pill" + (allow ? " warn" : "");
  }

  function renderToolsMeta(data) {
    var snmp = data.snmp || {};
    $("#toolsVersion").textContent = "v" + (snmp.version || "?") + " · " + (data.router ? data.router.ip : "");
    updateSetState();
  }

  function updateSetState() {
    var allow = !!(state.status && state.status.snmp && state.status.snmp.allow_set);
    var pill = $("#setState");
    if (pill) {
      pill.textContent = allow ? "armed" : "disabled";
      pill.className = "pill" + (allow ? " warn" : "");
    }
    updateSetButton();
  }

  function updateSetButton() {
    var allow = !!(state.status && state.status.snmp && state.status.snmp.allow_set);
    var ready = allow && readChecked("setConfirm") && readVal("setOid") && readVal("setValue");
    var button = $("#setBtn");
    if (button) button.disabled = !ready;
  }

  async function testConnection() {
    var out = $("#testOut");
    out.className = "test-out";
    out.textContent = "Probing the router…";
    try {
      var response = await fetch("/api/snmp/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildTestPayload())
      });
      var data = await response.json();
      if (data.ok) {
        var info = data.info || {};
        out.className = "test-out ok";
        out.innerHTML = "Connected in " + esc(info.ms) + " ms · <strong>" + esc(info.sys_name || "no sysName") +
          "</strong> · " + esc((info.sys_descr || "").slice(0, 120));
      } else {
        out.className = "test-out bad";
        out.textContent = "Failed: " + (data.error || "unknown error");
      }
    } catch (error) {
      out.className = "test-out bad";
      out.textContent = "Failed: " + error.message;
    }
  }

  async function saveSettings() {
    var out = $("#testOut");
    var button = $("#saveBtn");
    button.disabled = true;
    out.className = "test-out";
    out.textContent = "Saving and restarting the poller…";
    try {
      var response = await fetch("/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(collectSettings())
      });
      var data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || "HTTP " + response.status);
      state.config = data.config;
      populateSettings(data.config);
      out.className = "test-out ok";
      out.textContent = data.note
        ? "Saved. " + data.note
        : "Saved. The monitor restarted with the new configuration.";
      pollStatus();
    } catch (error) {
      out.className = "test-out bad";
      out.textContent = "Save failed: " + error.message;
    } finally {
      button.disabled = false;
    }
  }

  /* --------------------------------------------------------------- tools */
  function buildQuickOids() {
    $("#quickOids").innerHTML = QUICK_OIDS.map(function (item) {
      return '<button data-oid="' + esc(item[1]) + '" data-walk="' + (item[2] ? "1" : "0") + '">' + esc(item[0]) + "</button>";
    }).join("");
  }

  async function runToolQuery() {
    var oid = readVal("toolOid");
    var body = $("#toolBody");
    if (!oid) {
      body.innerHTML = '<tr class="empty"><td colspan="2">Enter an OID first.</td></tr>';
      return;
    }
    body.innerHTML = '<tr class="empty"><td colspan="2">Querying…</td></tr>';
    var payload = buildTestPayload();
    payload.oid = oid;
    payload.walk = readChecked("toolWalk");
    payload.max_rows = readNum("toolMaxRows", 100);
    try {
      var response = await fetch("/api/snmp/get", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      var data = await response.json();
      if (!data.ok) throw new Error(data.error || "query failed");
      var rows = data.rows || [];
      if (!rows.length) {
        body.innerHTML = '<tr class="empty"><td colspan="2">No rows returned.</td></tr>';
        return;
      }
      body.innerHTML = rows.map(function (row) {
        return '<tr><td class="mono small">' + esc(row.oid) + '</td><td class="mono small">' + esc(row.value) + "</td></tr>";
      }).join("");
    } catch (error) {
      body.innerHTML = '<tr class="empty"><td colspan="2">' +
        '<span style="color:var(--crit)">Error: ' + esc(error.message) + "</span></td></tr>";
    }
  }

  async function sendSet() {
    var out = $("#setOut");
    var oid = readVal("setOid");
    var value = readVal("setValue");
    var type = readVal("setType");
    var routerIp = (state.status && state.status.router && state.status.router.ip) || "the router";
    if (!window.confirm("Send SNMP SET to " + routerIp + "?\n\nOID: " + oid + "\nType: " + type + "\nValue: " + value)) {
      return;
    }
    out.className = "test-out";
    out.textContent = "Sending SET…";
    try {
      var response = await fetch("/api/snmp/set", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ oid: oid, value: value, type: type })
      });
      var data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || "HTTP " + response.status);
      out.className = "test-out ok";
      out.textContent = "SET acknowledged: " + (data.rows || []).map(function (row) {
        return row.oid + " = " + row.value;
      }).join(", ");
    } catch (error) {
      out.className = "test-out bad";
      out.textContent = "SET failed: " + error.message;
    }
  }

  /* ----------------------------------------------------------------- init */
  function bindNavigation() {
    $$("#nav button").forEach(function (button) {
      button.addEventListener("click", function () { setTab(button.dataset.tab); });
    });
    document.addEventListener("click", function (event) {
      var goto = event.target.closest("[data-goto]");
      if (goto) {
        event.preventDefault();
        setTab(goto.dataset.goto);
      }
    });
    var refresh = $("#refreshBtn");
    refresh.addEventListener("click", function () {
      refresh.disabled = true;
      pollStatus().finally(function () { refresh.disabled = false; });
    });
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        clearTimeout(state.pollTimer);
        pollStatus();
      }
    });
  }

  function bindTables() {
    $("#hostSearch").addEventListener("input", function () {
      if (state.status) renderHosts(state.status);
    });
    $("#hostSort").addEventListener("change", function () {
      if (state.status) renderHosts(state.status);
    });
    $("#flowSearch").addEventListener("input", function () {
      if (state.status) renderFlows(state.status);
    });

    $("#hostBody").addEventListener("click", function (event) {
      var row = event.target.closest("tr[data-host]");
      if (!row) return;
      state.hostSelection = row.dataset.host;
      state.hostHistory = null;
      state.historyIp = null;
      if (state.status) renderHosts(state.status);
      fetchHostHistory(state.hostSelection);
    });

    $("#topTalkers").addEventListener("click", function (event) {
      var row = event.target.closest("[data-host]");
      if (!row) return;
      state.hostSelection = row.dataset.host;
      state.hostHistory = null;
      state.historyIp = null;
      setTab("hosts");
      if (state.status) renderHosts(state.status);
      fetchHostHistory(state.hostSelection);
    });
  }

  function bindSettings() {
    $("#settingsForm").addEventListener("input", function () {
      state.settingsDirty = true;
    });
    $("#snmpVersion").addEventListener("change", toggleVersionBlocks);
    $("#testBtn").addEventListener("click", testConnection);
    $("#saveBtn").addEventListener("click", saveSettings);
  }

  function bindTools() {
    buildQuickOids();
    $("#toolGetBtn").addEventListener("click", runToolQuery);
    $("#toolOid").addEventListener("keydown", function (event) {
      if (event.key === "Enter") { event.preventDefault(); runToolQuery(); }
    });
    $("#quickOids").addEventListener("click", function (event) {
      var button = event.target.closest("button[data-oid]");
      if (!button) return;
      setValue("toolOid", button.dataset.oid);
      $("#toolWalk").checked = button.dataset.walk === "1";
      runToolQuery();
    });
    ["setOid", "setValue", "setConfirm", "setType"].forEach(function (id) {
      var el = $("#" + id);
      if (el) {
        el.addEventListener("input", updateSetButton);
        el.addEventListener("change", updateSetButton);
      }
    });
    $("#setBtn").addEventListener("click", sendSet);
  }

  window.addEventListener("DOMContentLoaded", function () {
    bindNavigation();
    bindTables();
    bindSettings();
    bindTools();
    loadConfig();
    pollStatus();
  });
})();
