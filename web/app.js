const state = {
  apiKey: "",
  tenant: "",
};

const storageKeys = {
  apiKey: "scvs.apiKey",
  tenant: "scvs.tenant",
  tenants: "scvs.tenants",
};

const headers = () => {
  const h = {};
  if (state.apiKey) h["X-API-Key"] = state.apiKey;
  if (state.tenant) h["X-Tenant"] = state.tenant;
  return h;
};

const apiGet = async (path) => {
  const res = await fetch(path, { headers: headers() });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || "request failed");
  }
  return res.json();
};

const apiPost = async (path, body) => {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers() },
    body: JSON.stringify(body ?? {}),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || "request failed");
  }
  return res.json();
};

const setText = (id, value) => {
  document.getElementById(id).textContent = value;
};

const setStatus = (message, kind = "") => {
  const bar = document.getElementById("statusBar");
  bar.textContent = message || "";
  bar.className = "status-bar" + (kind ? ` ${kind}` : "");
};

const setHealth = (message, kind = "") => {
  const bar = document.getElementById("healthBar");
  bar.textContent = message || "";
  bar.className = "health-bar" + (kind ? ` ${kind}` : "");
};

const loadStoredAuth = () => {
  const apiKey = localStorage.getItem(storageKeys.apiKey) || "";
  const tenant = localStorage.getItem(storageKeys.tenant) || "";
  state.apiKey = apiKey;
  state.tenant = tenant;
  document.getElementById("apiKey").value = apiKey;
  document.getElementById("tenant").value = tenant;
  renderTenantList();
};

const rememberTenant = (tenant) => {
  if (!tenant) return;
  const raw = localStorage.getItem(storageKeys.tenants);
  const list = raw ? JSON.parse(raw) : [];
  if (!list.includes(tenant)) {
    list.unshift(tenant);
  }
  localStorage.setItem(storageKeys.tenants, JSON.stringify(list.slice(0, 8)));
  renderTenantList();
};

const renderTenantList = () => {
  const datalist = document.getElementById("tenantList");
  const raw = localStorage.getItem(storageKeys.tenants);
  const list = raw ? JSON.parse(raw) : [];
  datalist.innerHTML = "";
  list.forEach((tenant) => {
    const option = document.createElement("option");
    option.value = tenant;
    datalist.appendChild(option);
  });
};

const renderRefs = (refs) => {
  const list = document.getElementById("refsList");
  list.innerHTML = "";

  refs.forEach((ref) => {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.textContent = ref.name;
    button.className = "secondary";
    button.onclick = () => loadRefDetails(ref);

    const head = document.createElement("span");
    head.className = "small";
    head.textContent = ref.head;

    item.append(button, head);
    list.append(item);
  });
};

const loadRefDetails = async (ref) => {
  try {
    const commit = await apiGet(`/api/v1/commits/${ref.head}`);
    setText("commitDetail", JSON.stringify(commit, null, 2));
    if (commit?.object) {
      const objRes = await fetch(`/api/v1/objects/${commit.object}`, { headers: headers() });
      const objText = await objRes.text();
      setText("objectDetail", objText);
    }
  } catch (err) {
    setText("commitDetail", err.message);
    setText("objectDetail", "");
  }
};

const refreshRefs = async () => {
  try {
    const refs = await apiGet("/api/v1/refs");
    renderRefs(refs);
    setStatus(`Loaded ${refs.length} refs`, "ok");
  } catch (err) {
    setText("refsList", err.message);
    setStatus(err.message, "error");
  }
};

const refreshHealth = async () => {
  try {
    const res = await fetch("/health");
    if (!res.ok) {
      setHealth("Health: error", "error");
      return;
    }
    const data = await res.json();
    const mysqlText =
      data.mysql_ok === true
        ? "MySQL: ok"
        : data.mysql_ok === false
          ? "MySQL: down"
          : "MySQL: off";
    const kind = data.status === "degraded" ? "degraded" : "ok";
    setHealth(`Health: ${data.status} | ${mysqlText}`, kind);
  } catch (err) {
    setHealth("Health: error", "error");
  }
};

const buildAuditParams = () => {
  const ref = document.getElementById("auditRef").value.trim();
  const author = document.getElementById("auditAuthor").value.trim();
  const limit = document.getElementById("auditLimit").value || "50";
  const params = new URLSearchParams({ limit });
  if (ref) params.set("ref", ref);
  if (author) params.set("author", author);
  return params;
};

const csvEscape = (value) => {
  if (value === null || value === undefined) return "";
  const str = String(value);
  if (/[",\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
};

const auditToCsv = (events) => {
  const columns = [
    "timestamp",
    "action",
    "reference",
    "commit",
    "object",
    "author",
    "public_key",
    "proposal",
  ];
  const header = columns.join(",");
  const rows = events.map((event) =>
    columns.map((col) => csvEscape(event?.[col])).join(","),
  );
  return [header, ...rows].join("\n");
};

const refreshAudit = async () => {
  const params = buildAuditParams();

  try {
    const data = await apiGet(`/api/v1/audit?${params.toString()}`);
    setText("auditOutput", data.map((e) => JSON.stringify(e)).join("\n"));
    setStatus(`Loaded ${data.length} audit entries`, "ok");
  } catch (err) {
    setText("auditOutput", err.message);
    setStatus(err.message, "error");
  }
};

const exportAuditCsv = async () => {
  const params = buildAuditParams();
  try {
    const data = await apiGet(`/api/v1/audit?${params.toString()}`);
    const csv = auditToCsv(data);
    const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
    const filename = `audit_${timestamp}.csv`;
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setStatus(`Exported ${data.length} audit entries`, "ok");
  } catch (err) {
    setStatus(err.message, "error");
  }
};

const renderDiff = (diffText) => {
  const container = document.getElementById("diffOutput");
  if (!diffText) {
    container.textContent = "No diff";
    return;
  }
  container.innerHTML = "";
  diffText.split("\n").forEach((line) => {
    const span = document.createElement("span");
    span.className = "diff-line";
    if (line.startsWith("+++ ") || line.startsWith("--- ")) {
      span.classList.add("diff-hunk");
    } else if (line.startsWith("@@")) {
      span.classList.add("diff-hunk");
    } else if (line.startsWith("+")) {
      span.classList.add("diff-add");
    } else if (line.startsWith("-")) {
      span.classList.add("diff-del");
    }
    span.textContent = line;
    container.appendChild(span);
  });
};

const runDiff = async () => {
  const from = document.getElementById("diffFrom").value.trim();
  const to = document.getElementById("diffTo").value.trim();
  if (!from || !to) {
    renderDiff("Provide both from and to");
    return;
  }

  const params = new URLSearchParams({ from, to });
  try {
    const data = await apiGet(`/api/v1/diff?${params.toString()}`);
    renderDiff(data.diff || "");
    setStatus("Diff loaded", "ok");
  } catch (err) {
    renderDiff(err.message);
    setStatus(err.message, "error");
  }
};

const refreshProposals = async () => {
  try {
    const list = await apiGet("/api/v1/proposals");
    const container = document.getElementById("proposalList");
    container.innerHTML = "";

    list.forEach((proposal) => {
      const item = document.createElement("li");
      const info = document.createElement("div");
      info.innerHTML = `<strong>${proposal.ref_name}</strong> ${proposal.status}<br/><span class="small">${proposal.id}</span>`;

      const actions = document.createElement("div");
      if (proposal.status === "pending") {
        const approveBtn = document.createElement("button");
        approveBtn.textContent = "Approve";
        approveBtn.onclick = async () => {
          try {
            const res = await apiPost(`/api/v1/proposals/${proposal.id}/approve`);
            approveBtn.textContent = `Approved: ${res.hash}`;
            approveBtn.disabled = true;
            setStatus(`Approved ${proposal.ref_name}`, "ok");
          } catch (err) {
            approveBtn.textContent = err.message;
            setStatus(err.message, "error");
          }
        };
        actions.appendChild(approveBtn);
      } else {
        const tag = document.createElement("span");
        tag.className = "small";
        tag.textContent = "approved";
        actions.appendChild(tag);
      }

      item.append(info, actions);
      container.append(item);
    });
    setStatus(`Loaded ${list.length} proposals`, "ok");
  } catch (err) {
    setText("proposalList", err.message);
    setStatus(err.message, "error");
  }
};

const saveAuth = () => {
  state.apiKey = document.getElementById("apiKey").value.trim();
  state.tenant = document.getElementById("tenant").value.trim();
  localStorage.setItem(storageKeys.apiKey, state.apiKey);
  localStorage.setItem(storageKeys.tenant, state.tenant);
  rememberTenant(state.tenant);
  setStatus("Auth applied", "ok");
  refreshRefs();
  refreshAudit();
  refreshProposals();
};

const clearAuth = () => {
  state.apiKey = "";
  state.tenant = "";
  document.getElementById("apiKey").value = "";
  document.getElementById("tenant").value = "";
  localStorage.removeItem(storageKeys.apiKey);
  localStorage.removeItem(storageKeys.tenant);
  setStatus("Cleared auth", "ok");
};

document.getElementById("saveAuth").addEventListener("click", saveAuth);
document.getElementById("clearAuth").addEventListener("click", clearAuth);
document.getElementById("refreshRefs").addEventListener("click", refreshRefs);
document.getElementById("refreshAudit").addEventListener("click", refreshAudit);
document.getElementById("exportAudit").addEventListener("click", exportAuditCsv);
document.getElementById("runDiff").addEventListener("click", runDiff);
document.getElementById("refreshProposals").addEventListener("click", refreshProposals);
document.getElementById("refreshHealth").addEventListener("click", refreshHealth);

loadStoredAuth();
refreshRefs();
refreshHealth();
setInterval(refreshHealth, 10000);
