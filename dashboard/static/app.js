(() => {
  const initTab = new URLSearchParams(location.search).get("tab");
  const state = {
    activeTab: initTab === "firewall" ? "firewall" : "dns",
    range: "all",
    autoTimer: null,
    dns: {
      client: "",
      status: "all",
      qtype: "all",
      q: "",
      hidePtr: false,
      limit: 120,
      offset: 0,
      domainTab: "domains",
      lastData: null,
    },
    fw: {
      verdict: "blocked",
      src: "",
      category: "all",
      proto: "all",
      port: "",
      q: "",
      hideStale: false,
      limit: 120,
      offset: 0,
      lastData: null,
    },
  };

  const $ = (id) => document.getElementById(id);

  function fmtNum(n) {
    return Number(n || 0).toLocaleString();
  }

  function fmtPct(part, total) {
    if (!total) return "0.0%";
    return `${((part / total) * 100).toFixed(1)}%`;
  }

  function fmtClock(ts) {
    if (!ts) return "—";
    return new Date(ts * 1000).toLocaleTimeString([], {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function fmtRelative(ts) {
    if (!ts) return "idle";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showError(msg) {
    const el = $("errorBanner");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function hideError() {
    $("errorBanner").classList.add("hidden");
  }

  function buildDnsParams(includePaging = true) {
    const d = state.dns;
    const p = new URLSearchParams();
    p.set("range", state.range);
    if (d.client) p.set("client", d.client);
    if (d.status !== "all") p.set("status", d.status);
    if (d.qtype !== "all") p.set("qtype", d.qtype);
    if (d.q) p.set("q", d.q);
    if (d.hidePtr) p.set("hide_ptr", "1");
    if (includePaging) {
      p.set("limit", String(d.limit));
      p.set("offset", String(d.offset));
    }
    return p;
  }

  function buildFwParams(includePaging = true) {
    const f = state.fw;
    const p = new URLSearchParams();
    p.set("verdict", f.verdict);
    p.set("range", state.range);
    if (f.src) p.set("src", f.src);
    if (f.category !== "all") p.set("category", f.category);
    if (f.proto !== "all") p.set("proto", f.proto);
    if (f.port) p.set("port", f.port);
    if (f.q) p.set("q", f.q);
    if (f.hideStale) p.set("hide_stale", "1");
    if (includePaging) {
      p.set("limit", String(f.limit));
      p.set("offset", String(f.offset));
    }
    return p;
  }

  async function loadDns() {
    try {
      const res = await fetch(`/api/dns?${buildDnsParams(true).toString()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.dns.lastData = data;
      if (state.activeTab === "dns") {
        renderMeta(data.meta);
      }
      renderDnsAll(data);
    } catch (err) {
      showError(`Failed to load DNS data: ${err.message}`);
    }
  }

  async function loadFirewall() {
    try {
      const res = await fetch(`/api/firewall?${buildFwParams(true).toString()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.fw.lastData = data;
      if (state.activeTab === "firewall") {
        renderMeta(data.meta);
      }
      renderFwAll(data);
    } catch (err) {
      showError(`Failed to load firewall data: ${err.message}`);
    }
  }

  function loadActiveTab() {
    if (state.activeTab === "firewall") {
      return loadFirewall();
    }
    return loadDns();
  }

  async function syncRouter() {
    const btn = $("syncBtn");
    const label = $("syncBtnLabel");
    const icon = btn.querySelector(".sync-icon");
    const led = $("syncLed");

    btn.disabled = true;
    label.textContent = "Syncing…";
    icon.classList.add("spinning");
    led.className = "led syncing";
    hideError();

    try {
      const res = await fetch("/api/sync", { method: "POST" });
      const body = await res.json();
      if (!res.ok || body.status === "error") {
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      led.className = "led";
      await loadActiveTab();
    } catch (err) {
      led.className = "led error";
      showError(`Router sync failed: ${err.message}`);
    } finally {
      btn.disabled = false;
      label.textContent = "Sync Router";
      icon.classList.remove("spinning");
    }
  }

  function renderMeta(meta) {
    const routerName = meta.router_name || "DD-WRT Router";
    $("routerNameTitle").textContent = routerName;
    const tabTitle = state.activeTab === "firewall" ? "Perimeter Firewall" : "DNS Telemetry";
    document.title = `${routerName} · ${tabTitle}`;
    $("metaRouter").textContent = meta.router_host || "192.168.1.1:8789";

    const ipScope = meta.ip_scope || "IPv4 iptables";
    const wanIface = meta.wan_iface || "wan";
    $("metaScope").textContent = `${ipScope} · WAN: ${wanIface}`;

    const mode = meta.transport || (meta.stream_connected ? "SSE Live" : "HTTP");
    $("metaSync").textContent = meta.last_sync_ts ? `${mode} · ${fmtClock(meta.last_sync_ts)}` : mode;

    const dnsCount = meta.dns_stored ?? 0;
    const fwCount = meta.fw_stored ?? 0;
    const srcList = meta.all_sources || meta.sources || [];
    $("metaSources").textContent = `${srcList.length} source${srcList.length === 1 ? "" : "s"} · ${fmtNum(dnsCount)} DNS / ${fmtNum(fwCount)} FW`;

    const led = $("syncLed");
    if (meta.last_sync_error) {
      led.className = "led error";
      showError(meta.last_sync_error);
    } else {
      led.className = "led";
      hideError();
    }
  }

  function renderAxis(axisEl, buckets) {
    const labelCount = Math.min(6, buckets.length);
    const labels = [];
    for (let i = 0; i < labelCount; i++) {
      const idx = labelCount === 1 ? 0 : Math.round((i / (labelCount - 1)) * (buckets.length - 1));
      labels.push(`<span>${escHtml(buckets[idx].label)}</span>`);
    }
    axisEl.innerHTML = labels.join("");
  }

  function positionTooltip(e, wrapEl, ttEl) {
    const wrap = wrapEl.getBoundingClientRect();
    const left = Math.min(wrap.width - ttEl.offsetWidth - 10, Math.max(8, e.clientX - wrap.left + 12));
    const top = Math.max(8, e.clientY - wrap.top - 10);
    ttEl.style.left = `${left}px`;
    ttEl.style.top = `${top}px`;
  }

  // ==================== DNS RENDERING ====================
  function renderDnsAll(data) {
    renderDnsFilters();
    renderDnsKpis(data);
    renderDnsTimeline(data.timeline);
    renderDnsDevices(data.devices);
    renderDnsLeaderboard(data);
    renderDnsQtypes(data.qtypes);
    renderDnsTable(data.queries);
  }

  function renderDnsFilters() {
    const d = state.dns;
    const chips = [];
    if (d.hidePtr) chips.push({ key: "hidePtr", text: "view: hiding PTR lookups" });
    if (d.client) {
      const dev = d.lastData?.devices?.find((x) => x.ip === d.client);
      const label = dev ? `${dev.name} (${dev.ip})` : d.client;
      chips.push({ key: "client", text: `device: ${label}` });
    }
    if (d.status !== "all") chips.push({ key: "status", text: `status: ${d.status}` });
    if (d.qtype !== "all") chips.push({ key: "qtype", text: `type: ${d.qtype}` });
    if (d.q) chips.push({ key: "q", text: `search: "${d.q}"` });

    const bar = $("dnsActiveFilterBar");
    const box = $("dnsActiveFilterChips");
    if (!chips.length) {
      bar.classList.add("hidden");
      box.innerHTML = "";
      return;
    }
    bar.classList.remove("hidden");
    box.innerHTML = chips
      .map(
        (c) =>
          `<span class="chip">${escHtml(c.text)}<button data-clear="${c.key}" aria-label="Remove filter">×</button></span>`
      )
      .join("");
  }

  function renderDnsKpis(data) {
    const s = data.summary;
    $("dnsKpiTotal").textContent = fmtNum(s.total);
    $("dnsKpiQpm").textContent = `${s.qpm} /m`;

    if (data.meta.earliest_ts && data.meta.latest_ts) {
      const from = new Date(data.meta.earliest_ts * 1000).toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      });
      $("dnsKpiSpan").textContent = `${from} → ${fmtClock(data.meta.latest_ts)}`;
    } else {
      $("dnsKpiSpan").textContent = "Awaiting log data";
    }

    $("dnsKpiBlocked").textContent = fmtNum(s.blocked);
    $("dnsKpiBlockedPct").textContent = fmtPct(s.blocked, s.total);
    $("dnsKpiCachedPct").textContent = fmtPct(s.cached, s.total);
    $("dnsKpiCachedCount").textContent = `${fmtNum(s.cached)} hits`;
    $("dnsKpiClients").textContent = fmtNum(s.active_clients);
    $("dnsKpiNxCount").textContent = `${fmtNum(s.nxdomain)} NX`;

    const topDev = data.devices.find((d) => d.total > 0);
    $("dnsKpiTopClient").textContent = topDev
      ? `Top talker: ${topDev.name} (${fmtNum(topDev.total)})`
      : "Top talker: —";
  }

  function renderDnsTimeline(buckets) {
    const svg = $("dnsTimelineSvg");
    const axis = $("dnsTimelineAxis");
    const empty = $("dnsTimelineEmpty");
    const tooltip = $("dnsChartTooltip");
    const wrap = $("dnsTimelineWrap");
    tooltip.classList.add("hidden");

    if (!buckets || !buckets.length) {
      svg.innerHTML = "";
      axis.innerHTML = "";
      svg.setAttribute("aria-label", "DNS query activity timeline: no queries in selected window");
      $("dnsTimelineSummary").textContent = "No DNS queries in selected time window.";
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    const sumAllowed = buckets.reduce((a, b) => a + b.allowed, 0);
    const sumCached = buckets.reduce((a, b) => a + b.cached, 0);
    const sumBlocked = buckets.reduce((a, b) => a + b.blocked, 0);
    const sumNx = buckets.reduce((a, b) => a + b.nxdomain, 0);
    const sumAll = sumAllowed + sumCached + sumBlocked + sumNx;
    const summaryText = `Stacked DNS query timeline from ${buckets[0].label} to ${buckets[buckets.length - 1].label}: ${fmtNum(sumAll)} total queries (${fmtNum(sumAllowed)} allowed, ${fmtNum(sumCached)} cached, ${fmtNum(sumBlocked)} blocked, ${fmtNum(sumNx)} NXDOMAIN).`;
    svg.setAttribute("aria-label", summaryText);
    $("dnsTimelineSummary").textContent = summaryText;

    const W = 800;
    const H = 160;
    const maxVal = Math.max(1, ...buckets.map((b) => b.allowed + b.cached + b.blocked + b.nxdomain));
    const slotW = W / buckets.length;
    const barW = Math.max(3, Math.min(24, slotW * 0.72));

    const cs = getComputedStyle(document.documentElement);
    const cAllowed = cs.getPropertyValue("--allowed").trim() || "#38bdf8";
    const cCached = cs.getPropertyValue("--cached").trim() || "#34d399";
    const cNx = cs.getPropertyValue("--nxdomain").trim() || "#fbbf24";
    const cBlocked = cs.getPropertyValue("--blocked").trim() || "#f43f5e";
    const cGrid = cs.getPropertyValue("--chart-grid").trim() || "rgba(255,255,255,0.05)";
    const cInk = cs.getPropertyValue("--ink").trim() || "#f8fafc";

    let html = "";
    for (let i = 1; i <= 3; i++) {
      const y = (H / 4) * i;
      html += `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="${cGrid}" stroke-width="1" />`;
    }

    buckets.forEach((b, idx) => {
      const xSlot = idx * slotW;
      const xBar = xSlot + (slotW - barW) / 2;
      let yCursor = H;
      const segments = [
        { val: b.allowed, color: cAllowed },
        { val: b.cached, color: cCached },
        { val: b.nxdomain, color: cNx },
        { val: b.blocked, color: cBlocked },
      ];
      let rects = `<rect class="bar-hit" x="${xSlot}" y="0" width="${slotW}" height="${H}" fill="transparent" />`;
      for (const seg of segments) {
        if (!seg.val) continue;
        const h = Math.max(1.5, (seg.val / maxVal) * (H - 8));
        yCursor -= h;
        rects += `<rect class="bar-seg" x="${xBar.toFixed(1)}" y="${yCursor.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="1.5" fill="${seg.color}" />`;
      }
      html += `<g class="chart-bar-group" data-idx="${idx}">${rects}</g>`;
    });

    svg.innerHTML = html;
    renderAxis(axis, buckets);

    svg.querySelectorAll(".chart-bar-group").forEach((g) => {
      g.addEventListener("mouseenter", (e) => {
        const b = buckets[Number(g.dataset.idx)];
        const total = b.allowed + b.cached + b.blocked + b.nxdomain;
        tooltip.innerHTML = `
          <div style="color:${cInk};font-weight:600;margin-bottom:4px">${escHtml(b.label)} · ${fmtNum(total)} queries</div>
          <div style="color:${cAllowed}">Allowed:  ${fmtNum(b.allowed)}</div>
          <div style="color:${cCached}">Cached:   ${fmtNum(b.cached)}</div>
          <div style="color:${cBlocked}">Blocked:  ${fmtNum(b.blocked)}</div>
          <div style="color:${cNx}">NXDOMAIN: ${fmtNum(b.nxdomain)}</div>
        `;
        tooltip.classList.remove("hidden");
        positionTooltip(e, wrap, tooltip);
      });
      g.addEventListener("mousemove", (e) => positionTooltip(e, wrap, tooltip));
      g.addEventListener("mouseleave", () => tooltip.classList.add("hidden"));
    });
  }

  function renderDnsDevices(devices) {
    $("dnsDeviceTotalBadge").textContent = `${devices.length}`;
    const list = $("dnsDeviceList");
    if (!devices.length) {
      list.innerHTML = `<div class="muted" style="padding:12px 0">No LAN devices discovered yet.</div>`;
      return;
    }

    list.innerHTML = devices
      .map((d) => {
        const selected = state.dns.client === d.ip;
        const idle = d.total === 0;
        const tot = Math.max(1, d.total);
        const pAllowed = (d.allowed / tot) * 100;
        const pCached = (d.cached / tot) * 100;
        const pNx = (d.nxdomain / tot) * 100;
        const pBlocked = (d.blocked / tot) * 100;

        const srBreakdown = d.total
          ? `Resolution breakdown: ${pAllowed.toFixed(0)}% allowed, ${pCached.toFixed(0)}% cached, ${pBlocked.toFixed(0)}% blocked, ${pNx.toFixed(0)}% NXDOMAIN.`
          : "No queries in selected window.";

        return `
          <button type="button" class="device-card ${selected ? "selected" : ""} ${idle ? "idle" : ""}" data-ip="${escHtml(d.ip)}" aria-pressed="${selected ? "true" : "false"}">
            <div class="device-top">
              <div>
                <span class="device-name">${escHtml(d.name)}</span>
                <span class="device-ip mono">${escHtml(d.ip)}</span>
              </div>
              <span class="device-total mono">${fmtNum(d.total)}</span>
            </div>
            <div class="device-bar" aria-hidden="true">
              <span style="width:${pAllowed}%;background:var(--allowed)"></span>
              <span style="width:${pCached}%;background:var(--cached)"></span>
              <span style="width:${pNx}%;background:var(--nxdomain)"></span>
              <span style="width:${pBlocked}%;background:var(--blocked)"></span>
            </div>
            <span class="sr-only">${escHtml(srBreakdown)}</span>
            <div class="device-meta mono">
              <span>${d.blocked ? `${fmtNum(d.blocked)} blk (${fmtPct(d.blocked, d.total)})` : "0 blocked"}</span>
              <span>${fmtRelative(d.last_seen)}</span>
            </div>
          </button>
        `;
      })
      .join("");
  }

  function renderDnsLeaderboard(data) {
    const map = {
      domains: { rows: data.top_domains, color: "var(--allowed)" },
      blocked: { rows: data.top_blocked, color: "var(--blocked)" },
      nxdomain: { rows: data.top_nxdomain, color: "var(--nxdomain)" },
    };
    const cfg = map[state.dns.domainTab] || map.domains;
    const box = $("dnsDomainLeaderboard");

    if (!cfg.rows || !cfg.rows.length) {
      box.innerHTML = `<div class="muted" style="padding:16px 4px;font-size:12px">No entries for this view.</div>`;
      return;
    }
    const maxC = Math.max(1, cfg.rows[0].count);
    box.innerHTML = cfg.rows
      .map((r) => {
        const pct = (r.count / maxC) * 100;
        return `
          <button class="bar-row" data-domain="${escHtml(r.domain)}" title="Filter queries by ${escHtml(r.domain)}">
            <span class="bar-fill" style="width:${pct}%;background:${cfg.color}"></span>
            <span class="bar-domain mono">${escHtml(r.domain)}</span>
            <span class="bar-count mono">${fmtNum(r.count)}</span>
          </button>
        `;
      })
      .join("");
  }

  function renderDnsQtypes(qtypes) {
    const box = $("dnsQtypeGrid");
    if (!qtypes || !qtypes.length) {
      box.innerHTML = `<span class="muted">—</span>`;
      return;
    }
    box.innerHTML = qtypes
      .map(
        (qt) => `
        <button type="button" class="meta-pill ${state.dns.qtype === qt.type ? "active" : ""}" data-qtype="${escHtml(qt.type)}" aria-pressed="${state.dns.qtype === qt.type ? "true" : "false"}">
          <span>${escHtml(qt.type)}</span>
          <span class="muted">${fmtNum(qt.count)}</span>
        </button>`
      )
      .join("");
  }

  function renderDnsTable(qData) {
    const tbody = $("dnsQueryTableBody");
    const empty = $("dnsTableEmpty");
    const rows = qData.rows || [];
    const start = qData.total ? qData.offset + 1 : 0;
    const end = qData.offset + rows.length;

    $("dnsStreamCountLabel").textContent = `Showing ${fmtNum(start)}–${fmtNum(end)} of ${fmtNum(qData.total)}`;
    $("dnsPageStatus").textContent = `Page ${Math.floor(qData.offset / qData.limit) + 1} / ${Math.max(1, Math.ceil(qData.total / qData.limit))}`;
    $("dnsPrevPageBtn").disabled = qData.offset <= 0;
    $("dnsNextPageBtn").disabled = end >= qData.total;

    if (!rows.length) {
      tbody.innerHTML = "";
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    tbody.innerHTML = rows
      .map((r) => {
        const ans = r.answers.length ? r.answers.join(", ") : r.upstream || "—";
        return `
          <tr class="${r.status === "blocked" ? "row-blocked" : ""}">
            <th scope="row" class="mono muted row-time" title="${escHtml(r.ts_iso)}">${fmtClock(r.ts)}</th>
            <td>
              <button type="button" class="cell-link" data-filter-ip="${escHtml(r.client_ip)}" title="Filter by ${escHtml(r.client_name)} (${escHtml(r.client_ip)})">
                <strong>${escHtml(r.client_name)}</strong>
              </button>
            </td>
            <td><span class="type-tag">${escHtml(r.qtype)}</span></td>
            <td class="domain-cell mono" title="${escHtml(r.domain)}">
              <button type="button" class="cell-link" data-filter-domain="${escHtml(r.domain)}">${escHtml(r.domain)}</button>
            </td>
            <td><span class="status-tag st-${escHtml(r.status)}" aria-label="Status: ${escHtml(r.status)}">${escHtml(r.status)}</span></td>
            <td class="answer-cell mono" title="${escHtml(ans)}">${escHtml(ans)}</td>
          </tr>
        `;
      })
      .join("");
  }

  // ==================== FIREWALL RENDERING ====================
  const CATEGORY_TOOLTIPS = {
    probe: "Inferred probe: well-known/privileged destination port, TCP SYN, non-TCP/UDP protocol, or portscan/bruteforce rule",
    stale: "Inferred stale return: late UDP from port 443/80/53 or TCP RST/FIN/ACK teardown to an ephemeral port (view-filterable; raw event preserved)",
    ping: "ICMP packet dropped by firewall",
    other: "Unsolicited dropped packet not matching probe, ping, or stale-return heuristics",
    outbound: "Accepted connection egressing the configured WAN interface",
    local: "Accepted connection staying on LAN or terminating at the router",
  };

  function renderFwAll(data) {
    renderFwKernelCounters(data.kernel_counters);
    renderFwFilters();
    renderFwKpis(data);
    renderFwTimeline(data.timeline);
    renderFwSources(data.top_sources);
    renderFwPorts(data.top_ports);
    renderFwProtos(data.protos);
    renderFwTable(data.events);
  }

  function renderFwKernelCounters(items) {
    const box = $("fwKernelCounters");
    if (!items || !items.length) {
      box.innerHTML = `<span class="muted mono">No kernel counter snapshot yet</span>`;
      return;
    }
    box.innerHTML = items
      .map((c) => {
        const available = c.available !== false && c.pkts !== null && c.pkts !== undefined;
        const title = available
          ? `${escHtml(c.bytes ?? "0")} bytes since last firewall reload`
          : "Rule or WAN interface not matched in current iptables snapshot (unavailable, not measured zero)";
        const valHtml = available
          ? `<span class="k-val">${fmtNum(c.pkts)}</span>`
          : `<span class="k-val muted">N/A</span>`;
        return `
        <span class="kernel-pill mono" title="${title}">
          <span class="k-name">${escHtml(c.label)}</span>
          ${valHtml}
        </span>`;
      })
      .join("");
  }

  function renderFwFilters() {
    const f = state.fw;
    const chips = [];
    if (f.hideStale) chips.push({ key: "hideStale", text: "view: hiding inferred stale return (raw events preserved)" });
    if (f.src) chips.push({ key: "src", text: `src: ${f.src}` });
    if (f.category !== "all") chips.push({ key: "category", text: `category: ${f.category}` });
    if (f.proto !== "all") chips.push({ key: "proto", text: `proto: ${f.proto}` });
    if (f.port) chips.push({ key: "port", text: `target: ${f.port}` });
    if (f.q) chips.push({ key: "q", text: `search: "${f.q}"` });

    const bar = $("fwActiveFilterBar");
    const box = $("fwActiveFilterChips");
    if (!chips.length) {
      bar.classList.add("hidden");
      box.innerHTML = "";
      return;
    }
    bar.classList.remove("hidden");
    box.innerHTML = chips
      .map(
        (c) =>
          `<span class="chip">${escHtml(c.text)}<button data-clear="${c.key}" aria-label="Remove filter">×</button></span>`
      )
      .join("");
  }

  function renderFwKpis(data) {
    const s = data.summary;
    const verdictCopy = {
      blocked: { kpi: "LOGGED DROPS", chart: "Perimeter Drop Timeline", table: "Packet Drop Log" },
      allowed: { kpi: "LOGGED ACCEPTS", chart: "Allowed Traffic Timeline", table: "Allowed Packet Log" },
      all: { kpi: "LOGGED EVENTS", chart: "Perimeter Traffic Timeline", table: "Packet Event Log" },
    }[state.fw.verdict] || { kpi: "LOGGED DROPS", chart: "Perimeter Drop Timeline", table: "Packet Drop Log" };
    $("fwKpiTotalLabel").textContent = verdictCopy.kpi;
    $("fwTimelineHeading").textContent = verdictCopy.chart;
    $("fwStreamHeading").textContent = verdictCopy.table;
    $("fwKpiTotal").textContent = fmtNum(s.total);
    $("fwKpiEpm").textContent = `${s.epm} /m`;

    if (data.meta.earliest_ts && data.meta.latest_ts) {
      const from = new Date(data.meta.earliest_ts * 1000).toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      });
      $("fwKpiSpan").textContent = `${from} → ${fmtClock(data.meta.latest_ts)}`;
    } else {
      $("fwKpiSpan").textContent = "Awaiting firewall log data";
    }

    $("fwKpiProbes").textContent = fmtNum(s.probe);
    $("fwKpiProbePct").textContent = fmtPct(s.probe, s.total);
    $("fwKpiPingSub").textContent = `${fmtNum(s.ping)} ICMP pings · ${fmtNum(s.other)} other`;

    $("fwKpiSources").textContent = fmtNum(s.unique_sources);
    $("fwKpiStaleBadge").textContent = `${fmtNum(s.stale)} stale`;
    const topSrc = data.top_sources[0];
    $("fwKpiTopSource").textContent = topSrc ? `Top: ${topSrc.ip} (${fmtNum(topSrc.count)})` : "Top: —";

    $("fwKpiTargets").textContent = fmtNum(s.unique_targets);
    const topPort = data.top_ports[0];
    $("fwKpiTopPortBadge").textContent = topPort ? `${topPort.port}` : "—";
    $("fwKpiTopPortSub").textContent = topPort
      ? `Most hit: ${topPort.service} (${fmtNum(topPort.count)})`
      : "Distinct destination ports / protos";
  }

  function renderFwTimeline(buckets) {
    const svg = $("fwTimelineSvg");
    const axis = $("fwTimelineAxis");
    const empty = $("fwTimelineEmpty");
    const tooltip = $("fwChartTooltip");
    const wrap = $("fwTimelineWrap");
    tooltip.classList.add("hidden");

    if (!buckets || !buckets.length) {
      svg.innerHTML = "";
      axis.innerHTML = "";
      svg.setAttribute("aria-label", "Perimeter firewall timeline: no events in selected window");
      $("fwTimelineSummary").textContent = "No firewall events in selected time window.";
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    const sumProbe = buckets.reduce((a, b) => a + b.probe, 0);
    const sumPing = buckets.reduce((a, b) => a + b.ping, 0);
    const sumOther = buckets.reduce((a, b) => a + b.other, 0);
    const sumStale = buckets.reduce((a, b) => a + b.stale, 0);
    const sumOut = buckets.reduce((a, b) => a + (b.outbound || 0), 0);
    const sumLoc = buckets.reduce((a, b) => a + (b.local || 0), 0);
    const sumAll = sumProbe + sumPing + sumOther + sumStale + sumOut + sumLoc;
    const summaryText = `Firewall timeline from ${buckets[0].label} to ${buckets[buckets.length - 1].label}: ${fmtNum(sumAll)} events (${fmtNum(sumProbe)} probes, ${fmtNum(sumPing)} pings, ${fmtNum(sumOther)} other, ${fmtNum(sumStale)} stale, ${fmtNum(sumOut)} outbound, ${fmtNum(sumLoc)} local).`;
    svg.setAttribute("aria-label", summaryText);
    $("fwTimelineSummary").textContent = summaryText;

    const W = 800;
    const H = 158;
    const maxVal = Math.max(
      1,
      ...buckets.map((b) => b.probe + b.ping + b.other + b.stale + (b.outbound || 0) + (b.local || 0))
    );
    const slotW = W / buckets.length;
    const barW = Math.max(3, Math.min(24, slotW * 0.72));

    const cs = getComputedStyle(document.documentElement);
    const cProbe = cs.getPropertyValue("--probe").trim() || "#f43f5e";
    const cPing = cs.getPropertyValue("--ping").trim() || "#fbbf24";
    const cOther = cs.getPropertyValue("--other").trim() || "#38bdf8";
    const cLocal = cs.getPropertyValue("--local").trim() || "#34d399";
    const cStale = cs.getPropertyValue("--stale").trim() || "#94a3b8";
    const cGrid = cs.getPropertyValue("--chart-grid").trim() || "rgba(255,255,255,0.05)";
    const cInk = cs.getPropertyValue("--ink").trim() || "#f8fafc";

    let html = "";
    for (let i = 1; i <= 3; i++) {
      const y = (H / 4) * i;
      html += `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="${cGrid}" stroke-width="1" />`;
    }

    buckets.forEach((b, idx) => {
      const xSlot = idx * slotW;
      const xBar = xSlot + (slotW - barW) / 2;
      let yCursor = H;
      const segs = [
        { val: b.outbound || 0, color: cOther },
        { val: b.local || 0, color: cLocal },
        { val: b.stale, color: cStale },
        { val: b.other, color: cOther },
        { val: b.ping, color: cPing },
        { val: b.probe, color: cProbe },
      ];
      let rects = `<rect class="bar-hit" x="${xSlot}" y="0" width="${slotW}" height="${H}" fill="transparent" />`;
      for (const seg of segs) {
        if (!seg.val) continue;
        const h = Math.max(1.5, (seg.val / maxVal) * (H - 8));
        yCursor -= h;
        rects += `<rect class="bar-seg" x="${xBar.toFixed(1)}" y="${yCursor.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="1.5" fill="${seg.color}" />`;
      }
      html += `<g class="chart-bar-group" data-idx="${idx}">${rects}</g>`;
    });

    svg.innerHTML = html;
    renderAxis(axis, buckets);

    svg.querySelectorAll(".chart-bar-group").forEach((g) => {
      g.addEventListener("mouseenter", (e) => {
        const b = buckets[Number(g.dataset.idx)];
        const total = b.probe + b.ping + b.other + b.stale + (b.outbound || 0) + (b.local || 0);
        tooltip.innerHTML = `
          <div style="color:${cInk};font-weight:600;margin-bottom:4px">${escHtml(b.label)} · ${fmtNum(total)} events</div>
          ${b.probe ? `<div style="color:${cProbe}">Probes:   ${fmtNum(b.probe)}</div>` : ""}
          ${b.ping ? `<div style="color:${cPing}">Pings:    ${fmtNum(b.ping)}</div>` : ""}
          ${b.other ? `<div style="color:${cOther}">Other:    ${fmtNum(b.other)}</div>` : ""}
          ${b.stale ? `<div style="color:${cStale}">Stale:    ${fmtNum(b.stale)}</div>` : ""}
          ${b.outbound ? `<div style="color:${cOther}">Outbound: ${fmtNum(b.outbound)}</div>` : ""}
          ${b.local ? `<div style="color:${cLocal}">Local:    ${fmtNum(b.local)}</div>` : ""}
        `;
        tooltip.classList.remove("hidden");
        positionTooltip(e, wrap, tooltip);
      });
      g.addEventListener("mousemove", (e) => positionTooltip(e, wrap, tooltip));
      g.addEventListener("mouseleave", () => tooltip.classList.add("hidden"));
    });
  }

  function renderFwSources(sources) {
    $("fwSrcCountBadge").textContent = `${sources.length}`;
    const box = $("fwSourceList");
    if (!sources.length) {
      box.innerHTML = `<div class="muted" style="padding:12px 0">No source IPs logged yet.</div>`;
      return;
    }

    box.innerHTML = sources
      .map((s) => {
        const selected = state.fw.src === s.ip;
        const multiPort = s.unique_ports >= 3 && s.probes > 0;
        const label = s.name ? `${s.name} (${s.ip})` : s.ip;
        return `
          <button type="button" class="src-card ${selected ? "selected" : ""}" data-src="${escHtml(s.ip)}" aria-pressed="${selected ? "true" : "false"}">
            <div class="src-top">
              <div>
                <span class="src-ip mono">${escHtml(label)}</span>
                ${multiPort ? `<span class="scanner-tag mono">SCANNER</span>` : ""}
              </div>
              <span class="src-count mono">${fmtNum(s.count)}</span>
            </div>
            <div class="src-meta mono">
              <span>${escHtml(s.protos.join("/"))} · ${s.unique_ports} port${s.unique_ports === 1 ? "" : "s"}</span>
              <span>${fmtRelative(s.last_seen)}</span>
            </div>
          </button>
        `;
      })
      .join("");
  }

  function renderFwPorts(ports) {
    const box = $("fwPortLeaderboard");
    if (!ports.length) {
      box.innerHTML = `<div class="muted" style="padding:12px 0">No targeted ports.</div>`;
      return;
    }
    const maxC = Math.max(1, ports[0].count);
    box.innerHTML = ports
      .map((p) => {
        const pct = (p.count / maxC) * 100;
        const isStale = p.service.startsWith("Late ");
        const color = isStale ? "var(--stale)" : p.proto === "ICMP" ? "var(--ping)" : "var(--probe)";
        return `
          <button class="bar-row" data-port="${escHtml(p.port)}" title="Filter events targeting ${escHtml(p.port)} (${escHtml(p.service)})">
            <span class="bar-fill" style="width:${pct}%;background:${color}"></span>
            <span class="bar-left">
              <span class="bar-port mono">${escHtml(p.port)}</span>
              <span class="bar-svc">${escHtml(p.service)}</span>
            </span>
            <span class="bar-count mono">${fmtNum(p.count)}</span>
          </button>
        `;
      })
      .join("");
  }

  function renderFwProtos(protos) {
    const box = $("fwProtoGrid");
    if (!protos.length) {
      box.innerHTML = `<span class="muted">—</span>`;
      return;
    }
    box.innerHTML = protos
      .map(
        (p) => `
        <button type="button" class="meta-pill ${state.fw.proto === p.proto.toUpperCase() ? "active" : ""}" data-proto="${escHtml(p.proto.toUpperCase())}" aria-pressed="${state.fw.proto === p.proto.toUpperCase() ? "true" : "false"}">
          <span>${escHtml(p.proto)}</span>
          <span class="muted">${fmtNum(p.count)}</span>
        </button>`
      )
      .join("");
  }

  function renderFwTable(evData) {
    const tbody = $("fwEventTableBody");
    const empty = $("fwTableEmpty");
    const rows = evData.rows || [];
    const start = evData.total ? evData.offset + 1 : 0;
    const end = evData.offset + rows.length;

    $("fwStreamCountLabel").textContent = `Showing ${fmtNum(start)}–${fmtNum(end)} of ${fmtNum(evData.total)}`;
    $("fwPageStatus").textContent = `Page ${Math.floor(evData.offset / evData.limit) + 1} / ${Math.max(1, Math.ceil(evData.total / evData.limit))}`;
    $("fwPrevPageBtn").disabled = evData.offset <= 0;
    $("fwNextPageBtn").disabled = end >= evData.total;

    if (!rows.length) {
      tbody.innerHTML = "";
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    tbody.innerHTML = rows
      .map((r) => {
        const srcLabel = r.src_name ? `${r.src_name}` : r.src_ip;
        const srcFull = r.spt !== null && !r.src_name ? `${srcLabel}:${r.spt}` : srcLabel;
        const dstPrefix = r.verdict === "allowed" && r.dst_ip ? `${r.dst_name || r.dst_ip}` : "";
        const targetDisp =
          r.dpt !== null
            ? `<button class="cell-link mono" data-filter-port="${r.dpt}">${dstPrefix ? `<span class="muted">${escHtml(dstPrefix)}</span>` : ""}<strong>:${r.dpt}</strong> <span class="muted">${escHtml(r.service)}</span></button>`
            : `<span class="mono">${dstPrefix ? `${escHtml(dstPrefix)} · ` : ""}${escHtml(r.service)}</span>`;
        const flagsHtml = r.flags.map((f) => `<span class="flag-tag">${escHtml(f)}</span>`).join("");
        const metaParts = [];
        if (r.in_iface && r.out_iface) metaParts.push(`${r.in_iface}→${r.out_iface}`);
        else if (r.in_iface) metaParts.push(`in:${r.in_iface}`);
        if (r.length !== null) metaParts.push(`${r.length}B`);
        if (r.ttl !== null) metaParts.push(`ttl:${r.ttl}`);
        if (r.action !== "DROP" && r.action !== "ACCEPT") metaParts.push(r.action);

        const catTip = CATEGORY_TOOLTIPS[r.category] || "Heuristic traffic classification";
        return `
          <tr class="${r.category === "probe" ? "row-probe" : ""}">
            <th scope="row" class="mono muted row-time" title="${escHtml(r.ts_iso)}">${fmtClock(r.ts)}</th>
            <td><span class="cat-tag cat-${escHtml(r.category)}" title="${escHtml(catTip)}" aria-label="Inferred category: ${escHtml(r.category)}">${escHtml(r.category)}</span></td>
            <td><span class="proto-tag">${escHtml(r.proto)}</span></td>
            <td class="mono">
              <button type="button" class="cell-link" data-filter-src="${escHtml(r.src_ip)}" title="${escHtml(r.src_ip)}${r.spt ? ":" + r.spt : ""}">${escHtml(srcFull)}</button>
            </td>
            <td>${targetDisp}</td>
            <td class="mono muted" style="font-size:11.5px">${flagsHtml}${escHtml(metaParts.join(" · "))}</td>
          </tr>
        `;
      })
      .join("");
  }

  // ==================== SHARED NAVIGATION & CONTROLS ====================
  function enableArrowNav(container) {
    container.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const items = Array.from(container.querySelectorAll("button"));
      const idx = items.indexOf(document.activeElement);
      if (idx === -1) return;
      e.preventDefault();
      const next = items[(idx + (e.key === "ArrowRight" ? 1 : -1) + items.length) % items.length];
      next.focus();
      next.click();
    });
  }

  function switchTab(tab) {
    state.activeTab = tab === "firewall" ? "firewall" : "dns";
    const isFw = state.activeTab === "firewall";

    $("viewDns").classList.toggle("hidden", isFw);
    $("viewFirewall").classList.toggle("hidden", !isFw);

    $("primaryTabs").querySelectorAll("button").forEach((b) => {
      const on = b.dataset.tab === state.activeTab;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });

    const url = new URL(location.href);
    url.searchParams.set("tab", state.activeTab);
    history.replaceState(null, "", url.toString());

    loadActiveTab();
  }

  function setDnsStatus(status) {
    state.dns.status = status;
    state.dns.offset = 0;
    $("dnsStatusPills").querySelectorAll("button").forEach((b) => {
      const on = b.dataset.status === status;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    document.querySelectorAll("[data-status-click]").forEach((card) => {
      card.setAttribute("aria-pressed", card.dataset.statusClick === status ? "true" : "false");
    });
    loadDns();
  }

  function setFwCategory(cat) {
    state.fw.category = cat;
    state.fw.offset = 0;
    $("fwCatPills").querySelectorAll("button").forEach((b) => {
      const on = b.dataset.cat === cat;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    document.querySelectorAll("[data-cat-click]").forEach((card) => {
      card.setAttribute("aria-pressed", card.dataset.catClick === cat ? "true" : "false");
    });
    loadFirewall();
  }

  // Event Wiring
  enableArrowNav($("primaryTabs"));
  enableArrowNav($("rangeSelector"));
  enableArrowNav($("dnsStatusPills"));
  enableArrowNav($("dnsDomainTabs"));
  enableArrowNav($("fwVerdictSelector"));
  enableArrowNav($("fwCatPills"));

  $("primaryTabs").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-tab]");
    if (!btn) return;
    switchTab(btn.dataset.tab);
  });

  $("rangeSelector").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-range]");
    if (!btn) return;
    state.range = btn.dataset.range;
    state.dns.offset = 0;
    state.fw.offset = 0;
    $("rangeSelector").querySelectorAll("button").forEach((b) => {
      const on = b === btn;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    loadActiveTab();
  });

  $("autoRefreshSelect").addEventListener("change", (e) => {
    const secs = Number(e.target.value);
    if (state.autoTimer) clearInterval(state.autoTimer);
    state.autoTimer = secs > 0 ? setInterval(loadActiveTab, secs * 1000) : null;
  });

  $("syncBtn").addEventListener("click", syncRouter);

  $("exportBtn").addEventListener("click", () => {
    if (state.activeTab === "firewall") {
      window.location.href = `/api/export/firewall.csv?${buildFwParams(false).toString()}`;
    } else {
      window.location.href = `/api/export/dns.csv?${buildDnsParams(false).toString()}`;
    }
  });

  // DNS Controls
  $("hidePtrToggle").addEventListener("change", (e) => {
    state.dns.hidePtr = e.target.checked;
    state.dns.offset = 0;
    loadDns();
  });

  $("dnsStatusPills").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-status]");
    if (!btn) return;
    setDnsStatus(btn.dataset.status);
  });

  document.querySelectorAll("[data-status-click]").forEach((card) => {
    const toggle = () => {
      const target = card.dataset.statusClick;
      setDnsStatus(state.dns.status === target ? "all" : target);
    };
    card.addEventListener("click", toggle);
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggle();
      }
    });
  });

  $("dnsDeviceList").addEventListener("click", (e) => {
    const card = e.target.closest(".device-card");
    if (!card) return;
    const ip = card.dataset.ip;
    state.dns.client = state.dns.client === ip ? "" : ip;
    state.dns.offset = 0;
    loadDns();
  });

  $("dnsDomainTabs").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-tab]");
    if (!btn) return;
    state.dns.domainTab = btn.dataset.tab;
    $("dnsDomainTabs").querySelectorAll("button").forEach((b) => {
      const on = b === btn;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    if (state.dns.lastData) renderDnsLeaderboard(state.dns.lastData);
  });

  $("dnsDomainLeaderboard").addEventListener("click", (e) => {
    const row = e.target.closest(".bar-row");
    if (!row) return;
    state.dns.q = row.dataset.domain;
    $("dnsSearchInput").value = state.dns.q;
    state.dns.offset = 0;
    loadDns();
  });

  $("dnsQtypeGrid").addEventListener("click", (e) => {
    const pill = e.target.closest(".meta-pill");
    if (!pill) return;
    const qt = pill.dataset.qtype;
    state.dns.qtype = state.dns.qtype === qt ? "all" : qt;
    state.dns.offset = 0;
    loadDns();
  });

  $("dnsQueryTableBody").addEventListener("click", (e) => {
    const ipBtn = e.target.closest("[data-filter-ip]");
    if (ipBtn) {
      state.dns.client = ipBtn.dataset.filterIp;
      state.dns.offset = 0;
      loadDns();
      return;
    }
    const domBtn = e.target.closest("[data-filter-domain]");
    if (domBtn) {
      state.dns.q = domBtn.dataset.filterDomain;
      $("dnsSearchInput").value = state.dns.q;
      state.dns.offset = 0;
      loadDns();
    }
  });

  let dnsSearchTimer = null;
  $("dnsSearchInput").addEventListener("input", (e) => {
    clearTimeout(dnsSearchTimer);
    dnsSearchTimer = setTimeout(() => {
      state.dns.q = e.target.value.trim();
      state.dns.offset = 0;
      loadDns();
    }, 180);
  });

  $("dnsActiveFilterChips").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-clear]");
    if (!btn) return;
    const k = btn.dataset.clear;
    if (k === "hidePtr") {
      state.dns.hidePtr = false;
      $("hidePtrToggle").checked = false;
    }
    if (k === "client") state.dns.client = "";
    if (k === "status") {
      setDnsStatus("all");
      return;
    }
    if (k === "qtype") state.dns.qtype = "all";
    if (k === "q") {
      state.dns.q = "";
      $("dnsSearchInput").value = "";
    }
    state.dns.offset = 0;
    loadDns();
  });

  $("dnsClearFiltersBtn").addEventListener("click", () => {
    state.dns.hidePtr = false;
    $("hidePtrToggle").checked = false;
    state.dns.client = "";
    state.dns.status = "all";
    state.dns.qtype = "all";
    state.dns.q = "";
    state.dns.offset = 0;
    $("dnsSearchInput").value = "";
    $("dnsStatusPills").querySelectorAll("button").forEach((b) => {
      const on = b.dataset.status === "all";
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    document.querySelectorAll("[data-status-click]").forEach((card) => {
      card.setAttribute("aria-pressed", "false");
    });
    loadDns();
  });

  $("dnsPrevPageBtn").addEventListener("click", () => {
    state.dns.offset = Math.max(0, state.dns.offset - state.dns.limit);
    loadDns();
  });

  $("dnsNextPageBtn").addEventListener("click", () => {
    state.dns.offset += state.dns.limit;
    loadDns();
  });

  // Firewall Controls
  $("fwVerdictSelector").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-verdict]");
    if (!btn) return;
    state.fw.verdict = btn.dataset.verdict;
    state.fw.category = "all";
    state.fw.src = "";
    state.fw.port = "";
    state.fw.offset = 0;
    $("fwVerdictSelector").querySelectorAll("button").forEach((b) => {
      const on = b === btn;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    $("fwCatPills").querySelectorAll("button").forEach((b) => {
      const on = b.dataset.cat === "all";
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    document.querySelectorAll("[data-cat-click]").forEach((card) => {
      card.setAttribute("aria-pressed", "false");
    });
    loadFirewall();
  });

  $("fwHideStaleToggle").addEventListener("change", (e) => {
    state.fw.hideStale = e.target.checked;
    state.fw.offset = 0;
    loadFirewall();
  });

  $("fwCatPills").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-cat]");
    if (!btn) return;
    setFwCategory(btn.dataset.cat);
  });

  document.querySelectorAll("[data-cat-click]").forEach((card) => {
    const toggle = () => {
      const target = card.dataset.catClick;
      setFwCategory(state.fw.category === target ? "all" : target);
    };
    card.addEventListener("click", toggle);
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggle();
      }
    });
  });

  $("fwSourceList").addEventListener("click", (e) => {
    const card = e.target.closest(".src-card");
    if (!card) return;
    const ip = card.dataset.src;
    state.fw.src = state.fw.src === ip ? "" : ip;
    state.fw.offset = 0;
    loadFirewall();
  });

  $("fwPortLeaderboard").addEventListener("click", (e) => {
    const row = e.target.closest(".bar-row");
    if (!row) return;
    const p = row.dataset.port;
    state.fw.port = state.fw.port === p ? "" : p;
    state.fw.offset = 0;
    loadFirewall();
  });

  $("fwProtoGrid").addEventListener("click", (e) => {
    const pill = e.target.closest(".meta-pill");
    if (!pill) return;
    const pr = pill.dataset.proto;
    state.fw.proto = state.fw.proto === pr ? "all" : pr;
    state.fw.offset = 0;
    loadFirewall();
  });

  $("fwEventTableBody").addEventListener("click", (e) => {
    const srcBtn = e.target.closest("[data-filter-src]");
    if (srcBtn) {
      state.fw.src = srcBtn.dataset.filterSrc;
      state.fw.offset = 0;
      loadFirewall();
      return;
    }
    const portBtn = e.target.closest("[data-filter-port]");
    if (portBtn) {
      state.fw.port = portBtn.dataset.filterPort;
      state.fw.offset = 0;
      loadFirewall();
    }
  });

  let fwSearchTimer = null;
  $("fwSearchInput").addEventListener("input", (e) => {
    clearTimeout(fwSearchTimer);
    fwSearchTimer = setTimeout(() => {
      state.fw.q = e.target.value.trim();
      state.fw.offset = 0;
      loadFirewall();
    }, 180);
  });

  $("fwActiveFilterChips").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-clear]");
    if (!btn) return;
    const k = btn.dataset.clear;
    if (k === "hideStale") {
      state.fw.hideStale = false;
      $("fwHideStaleToggle").checked = false;
    }
    if (k === "src") state.fw.src = "";
    if (k === "category") {
      setFwCategory("all");
      return;
    }
    if (k === "proto") state.fw.proto = "all";
    if (k === "port") state.fw.port = "";
    if (k === "q") {
      state.fw.q = "";
      $("fwSearchInput").value = "";
    }
    state.fw.offset = 0;
    loadFirewall();
  });

  $("fwClearFiltersBtn").addEventListener("click", () => {
    state.fw.hideStale = false;
    $("fwHideStaleToggle").checked = false;
    state.fw.src = "";
    state.fw.category = "all";
    state.fw.proto = "all";
    state.fw.port = "";
    state.fw.q = "";
    state.fw.offset = 0;
    $("fwSearchInput").value = "";
    $("fwCatPills").querySelectorAll("button").forEach((b) => {
      const on = b.dataset.cat === "all";
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    document.querySelectorAll("[data-cat-click]").forEach((card) => {
      card.setAttribute("aria-pressed", "false");
    });
    loadFirewall();
  });

  $("fwPrevPageBtn").addEventListener("click", () => {
    state.fw.offset = Math.max(0, state.fw.offset - state.fw.limit);
    loadFirewall();
  });

  $("fwNextPageBtn").addEventListener("click", () => {
    state.fw.offset += state.fw.limit;
    loadFirewall();
  });

  // Theme Switcher
  function syncThemeButton() {
    const isLight = document.documentElement.dataset.theme === "light";
    $("themeToggleIcon").textContent = isLight ? "☾" : "☀";
    $("themeToggleLabel").textContent = isLight ? "Dark" : "Light";
    $("themeToggleBtn").setAttribute("aria-pressed", isLight ? "true" : "false");
  }

  $("themeToggleBtn").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("ddwrt-theme", next); } catch (_) {}
    syncThemeButton();
    if (state.dns.lastData) renderDnsTimeline(state.dns.lastData.timeline);
    if (state.fw.lastData) renderFwTimeline(state.fw.lastData.timeline);
  });

  syncThemeButton();
  switchTab(state.activeTab);
  state.autoTimer = setInterval(loadActiveTab, 3000);
})();
