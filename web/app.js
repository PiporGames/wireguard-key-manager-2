"use strict";

// Inicializa y encapsula la interfaz administrativa de WireGuard.
(() => {
  // Estado y arranque de la aplicacion

  const csrfToken = window.WG_ADMIN && window.WG_ADMIN.csrfToken;
  const responseTimeouts = new WeakMap();
  const state = {
    subnets: [],
    peers: [],
    selectedSubnetId: null,
    peerRequest: 0,
    configText: "",
    pingSubnetId: null,
    sessionExpired: false,
  };

  const elements = {};

  class SessionExpiredError extends Error {}

  document.addEventListener("DOMContentLoaded", init);

  // Inicializacion y eventos

  // Inicializa las referencias del DOM, los eventos y los datos de la interfaz.
  function init() {
    [
      "theme-toggle",
      "refresh-all",
      "stat-subnets",
      "stat-active",
      "stat-peers",
      "stat-health",
      "subnet-list",
      "subnet-list-empty",
      "subnet-detail",
      "subnet-detail-empty",
      "create-subnet",
      "create-peer",
      "peers-loading",
      "peers-empty",
      "peers-table-wrap",
      "peers-body",
      "toast-region",
      "session-expired",
      "subnet-dialog",
      "subnet-form",
      "subnet-dialog-kicker",
      "subnet-dialog-title",
      "subnet-id",
      "subnet-name",
      "subnet-cidr",
      "cidr-help",
      "subnet-endpoint",
      "subnet-dns",
      "allowed-subnets",
      "subnet-extra-ips",
      "save-subnet",
      "peer-dialog",
      "peer-form",
      "peer-name",
      "peer-subnet",
      "peer-subnet-name",
      "peer-ip-prefix",
      "peer-ip-octet",
      "peer-local-ip",
      "move-dialog",
      "move-form",
      "move-name",
      "move-subnet",
      "move-ip-prefix",
      "move-ip-octet",
      "config-dialog",
      "config-title",
      "config-output",
      "copy-config",
      "ping-dialog",
      "ping-title",
      "ping-results",
      "repeat-ping",
    ].forEach((id) => {
      elements[id] = document.getElementById(id);
    });

    bindEvents();
    updateThemeButton();
    refreshAll().catch(reportError);
  }

  // Registra los controladores de interaccion de la interfaz.
  function bindEvents() {
    elements["theme-toggle"].addEventListener("click", toggleTheme);
    // Actualiza todos los datos al pulsar y gestiona el estado ocupado del boton.
    elements["refresh-all"].addEventListener("click", (event) => {
      runBusy(event.currentTarget, async () => {
        await refreshAll();
        showToast("Datos actualizados.", "success");
      });
    });

    // Abre el formulario de creacion al pulsar el control correspondiente.
    // Ignora el evento del boton para abrir siempre un formulario de creacion limpio.
    elements["create-subnet"].addEventListener("click", () => openSubnetForm());
    elements["subnet-list"].addEventListener("click", handleSubnetSelection);
    elements["subnet-detail"].addEventListener("click", handleSubnetAction);
    elements["subnet-form"].addEventListener("submit", saveSubnet);

    elements["create-peer"].addEventListener("click", openPeerForm);
    elements["peer-form"].addEventListener("submit", createPeer);
    elements["peers-body"].addEventListener("click", handlePeerAction);
    elements["move-form"].addEventListener("submit", movePeer);
    elements["move-subnet"].addEventListener("change", updateMoveIpPrefix);

    // Copia la configuracion de forma asincrona y controla el estado del boton.
    elements["copy-config"].addEventListener("click", (event) => {
      runBusy(event.currentTarget, async () => {
        await copyText(state.configText);
        showToast("Configuracion copiada.", "success");
      });
    });
    // Repite el ping de la subred activa y controla el estado del boton.
    elements["repeat-ping"].addEventListener("click", (event) => {
      if (state.pingSubnetId) {
        runBusy(event.currentTarget, () => runPing(state.pingSubnetId));
      }
    });

    // Registra en cada control el cierre del dialogo indicado en sus datos.
    document.querySelectorAll("[data-close-dialog]").forEach((button) => {
      button.addEventListener("click", () => closeDialog(button.dataset.closeDialog));
    });
    // Permite cerrar cada dialogo al pulsar directamente sobre su fondo.
    document.querySelectorAll("dialog").forEach((dialog) => {
      dialog.addEventListener("click", (event) => {
        if (event.target === dialog) dialog.close();
      });
    });

    const themeQuery = window.matchMedia("(prefers-color-scheme: dark)");
    if (typeof themeQuery.addEventListener === "function") {
      // Sincroniza el boton cuando cambia el tema del sistema sin tema explicito.
      themeQuery.addEventListener("change", () => {
        if (!document.documentElement.dataset.theme) updateThemeButton();
      });
    }
  }

  // Carga de datos desde la API

  // Recarga secuencialmente las subredes y los peers.
  async function refreshAll(preferredSubnetId) {
    await loadSubnets(preferredSubnetId);
    await loadPeers();
  }

  // Carga las subredes y sincroniza la seleccion y sus vistas dependientes.
  async function loadSubnets(preferredSubnetId) {
    const payload = await apiJson("/api/subnets");
    if (!Array.isArray(payload)) {
      throw new Error("La API devolvio una lista de subredes invalida.");
    }

    state.subnets = payload;
    const preferredExists = preferredSubnetId && getSubnet(preferredSubnetId);
    if (preferredExists) {
      state.selectedSubnetId = preferredSubnetId;
    } else if (!getSubnet(state.selectedSubnetId)) {
      state.selectedSubnetId = state.subnets[0] ? state.subnets[0].id : null;
    }

    renderSubnets();
    renderSubnetDetail();
    renderStats();
    const selectedSubnet = getSubnet(state.selectedSubnetId);
    elements["create-peer"].disabled = !selectedSubnet || !selectedSubnet.active;
  }

  // Carga los peers de la subred seleccionada y descarta respuestas obsoletas.
  async function loadPeers() {
    const requestId = ++state.peerRequest;
    const subnetId = state.selectedSubnetId;
    elements["peers-loading"].hidden = false;
    elements["peers-empty"].hidden = true;
    elements["peers-table-wrap"].hidden = true;

    if (!subnetId) {
      state.peers = [];
      elements["peers-loading"].hidden = true;
      renderPeers();
      return;
    }

    try {
      const payload = await apiJson(`/api/peers?subnet_id=${encodeURIComponent(subnetId)}`);
      if (!Array.isArray(payload)) {
        throw new Error("La API devolvio una lista de peers invalida.");
      }
      if (requestId !== state.peerRequest) return;
      state.peers = payload;
      renderPeers();
    } finally {
      if (requestId === state.peerRequest) {
        elements["peers-loading"].hidden = true;
      }
    }
  }

  // Renderizado del panel

  // Calcula y muestra las estadisticas generales de las subredes.
  function renderStats() {
    // Cuenta mediante filtrado las subredes que estan activas.
    const active = state.subnets.filter((subnet) => Boolean(subnet.active)).length;
    // Acumula el numero total de peers declarado por las subredes.
    const peerCount = state.subnets.reduce(
      (total, subnet) => total + Number(subnet.peer_count || 0),
      0,
    );
    elements["stat-subnets"].textContent = String(state.subnets.length);
    elements["stat-active"].textContent = `${active} activas`;
    elements["stat-peers"].textContent = String(peerCount);
    if (state.subnets.length === 0) {
      elements["stat-health"].textContent = "Sin redes";
    } else if (active === state.subnets.length) {
      elements["stat-health"].textContent = "Correcto";
    } else {
      elements["stat-health"].textContent = "Revisar";
    }
  }

  // Renderiza la lista de subredes y su estado de seleccion.
  function renderSubnets() {
    const list = elements["subnet-list"];
    list.replaceChildren();
    elements["subnet-list-empty"].hidden = state.subnets.length !== 0;

    // Crea un boton descriptivo para cada subred disponible.
    state.subnets.forEach((subnet) => {
      const button = document.createElement("button");
      const isActive = Boolean(subnet.active);
      button.type = "button";
      button.className = `subnet-item${subnet.id === state.selectedSubnetId ? " active" : ""}`;
      button.dataset.subnetId = subnet.id;
      button.setAttribute("aria-pressed", String(subnet.id === state.selectedSubnetId));
      button.innerHTML = `
        <strong>${escapeHtml(subnet.name)}</strong>
        <code>${escapeHtml(subnet.cidr)}</code>
        <small><span class="status-dot ${isActive ? "active" : "inactive"}"></span>${escapeHtml(subnet.interface)}:${escapeHtml(subnet.listen_port)}</small>
        <span class="subnet-count">${escapeHtml(subnet.peer_count || 0)} peers</span>
      `;
      list.appendChild(button);
    });
  }

  // Renderiza los datos y acciones de la subred seleccionada.
  function renderSubnetDetail() {
    const subnet = getSubnet(state.selectedSubnetId);
    elements["subnet-detail-empty"].hidden = Boolean(subnet);
    elements["subnet-detail"].hidden = !subnet;
    if (!subnet) {
      elements["subnet-detail"].replaceChildren();
      return;
    }

    // Convierte las subredes permitidas en etiquetas HTML descriptivas.
    const allowedTags = subnet.allowed_subnet_ids && subnet.allowed_subnet_ids.length
      ? subnet.allowed_subnet_ids.map((id) => {
        const item = getSubnet(id);
        return `<span class="tag" title="${escapeHtml(id)}">${escapeHtml(item ? item.name : id)}</span>`;
      }).join("")
      : '<span class="tag">Ninguna</span>';
    // Convierte los CIDR adicionales en etiquetas HTML.
    const extraTags = subnet.extra_allowed_ips && subnet.extra_allowed_ips.length
      ? subnet.extra_allowed_ips.map((cidr) => `<span class="tag">${escapeHtml(cidr)}</span>`).join("")
      : '<span class="tag">Ninguno</span>';
    const statusClass = subnet.active ? "active" : "inactive";
    const statusText = subnet.active ? "Activa" : "Inactiva";
    const lifecycleAction = subnet.active ? "stop" : "start";
    const lifecycleText = subnet.active ? "Apagar" : "Encender";

    elements["subnet-detail"].innerHTML = `
      <div class="detail-top">
        <div>
          <p class="eyebrow">SUBRED SELECCIONADA</p>
          <div class="detail-title-row">
            <h2>${escapeHtml(subnet.name)}</h2>
            <span class="status-badge ${statusClass}">${statusText}</span>
          </div>
          <p class="detail-subtitle">${escapeHtml(subnet.id)} / ${escapeHtml(subnet.cidr)}</p>
        </div>
        <div class="detail-actions">
          <button class="button ${subnet.active ? "danger" : "primary"} compact" type="button" data-subnet-action="${lifecycleAction}">${lifecycleText}</button>
          <button class="button secondary compact" type="button" data-subnet-action="ping"${subnet.active ? "" : " disabled"}>Ping</button>
          <button class="button secondary compact" type="button" data-subnet-action="edit">Editar</button>
          <button class="button danger compact" type="button" data-subnet-action="delete">Eliminar</button>
        </div>
      </div>
      <div class="detail-grid">
        <div class="detail-item"><span>Interfaz</span><code>${escapeHtml(subnet.interface)}</code></div>
        <div class="detail-item"><span>Servidor</span><code>${escapeHtml(subnet.server_ip)}</code></div>
        <div class="detail-item"><span>Endpoint</span><code>${escapeHtml(subnet.endpoint_host)}:${escapeHtml(subnet.listen_port)}</code></div>
        <div class="detail-item"><span>DNS</span><code>${escapeHtml(subnet.dns)}</code></div>
        <div class="detail-item detail-span"><span>Subredes permitidas</span><div class="tag-list">${allowedTags}</div></div>
        <div class="detail-item detail-span"><span>CIDRs adicionales</span><div class="tag-list">${extraTags}</div></div>
      </div>
    `;
  }

  // Renderiza la tabla de peers y sus acciones disponibles.
  function renderPeers() {
    const body = elements["peers-body"];
    body.replaceChildren();
    elements["peers-empty"].hidden = state.peers.length !== 0;
    elements["peers-table-wrap"].hidden = state.peers.length === 0;

    // Crea una fila de tabla completa para cada peer.
    state.peers.forEach((peer) => {
      const row = document.createElement("tr");
      row.innerHTML = `
        <td data-label="Nombre"><strong>${escapeHtml(peer.name)}</strong></td>
        <td data-label="Subred"><span class="subnet-chip">${escapeHtml(peer.subnet_name || peer.subnet_id)}</span></td>
        <td data-label="IP WireGuard"><code>${escapeHtml(peer.ip)}</code></td>
        <td data-label="IP local">${peer.localip ? `<code>${escapeHtml(peer.localip)}</code>` : "-"}</td>
        <td data-label="Clave publica"><code class="public-key" title="${escapeHtml(peer.public_key)}">${escapeHtml(shortKey(peer.public_key))}</code></td>
        <td data-label="Acciones" class="actions-column">
          <div class="row-actions">
            <button class="button secondary tiny" type="button" data-peer-action="config" data-peer-name="${escapeHtml(peer.name)}">Config</button>
            <button class="button secondary tiny" type="button" data-peer-action="download" data-peer-name="${escapeHtml(peer.name)}">Archivo</button>
            <button class="button secondary tiny" type="button" data-peer-action="base64" data-peer-name="${escapeHtml(peer.name)}">Base64</button>
            <button class="button secondary tiny" type="button" data-peer-action="private" data-peer-name="${escapeHtml(peer.name)}">Privada</button>
            <button class="button secondary tiny" type="button" data-peer-action="move" data-peer-name="${escapeHtml(peer.name)}">Mover</button>
            <button class="button danger tiny" type="button" data-peer-action="delete" data-peer-name="${escapeHtml(peer.name)}">Eliminar</button>
          </div>
        </td>
      `;
      body.appendChild(row);
    });
  }

  // Seleccion y acciones de subredes

  // Selecciona la subred pulsada y actualiza las vistas relacionadas.
  function handleSubnetSelection(event) {
    const button = event.target.closest("[data-subnet-id]");
    if (!button) return;
    state.selectedSubnetId = button.dataset.subnetId;
    renderSubnets();
    renderSubnetDetail();
    const subnet = getSubnet(state.selectedSubnetId);
    elements["create-peer"].disabled = !subnet || !subnet.active;
    loadPeers().catch(reportError);
  }

  // Delega las acciones de edicion, borrado y ping de una subred.
  function handleSubnetAction(event) {
    const button = event.target.closest("[data-subnet-action]");
    const subnet = getSubnet(state.selectedSubnetId);
    if (!button || !subnet) return;

    if (button.dataset.subnetAction === "edit") {
      openSubnetForm(subnet);
    } else if (button.dataset.subnetAction === "delete") {
      deleteSubnet(button, subnet);
    } else if (button.dataset.subnetAction === "ping") {
      // Ejecuta el ping manteniendo bloqueado el boton durante la operacion.
      runBusy(button, () => runPing(subnet.id));
    } else if (button.dataset.subnetAction === "start" || button.dataset.subnetAction === "stop") {
      changeSubnetState(button, subnet, button.dataset.subnetAction);
    }
  }

  // Enciende o apaga la interfaz asociada a una subred.
  function changeSubnetState(button, subnet, action) {
    if (action === "stop" && !window.confirm(`Apagar la subred "${subnet.name}"? Sus peers quedaran sin conexion.`)) return;
    runBusy(button, async () => {
      await apiJson(`/api/subnets/${action}`, {
        method: "POST",
        body: { subnet_id: subnet.id },
      });
      await refreshAll(subnet.id);
      showToast(action === "start" ? "Subred encendida." : "Subred apagada.", "success");
    });
  }

  // Creacion, edicion y borrado de subredes

  // Prepara y abre el formulario para crear o editar una subred.
  function openSubnetForm(subnet) {
    const isEdit = Boolean(subnet);
    elements["subnet-form"].dataset.mode = isEdit ? "edit" : "create";
    elements["subnet-dialog-kicker"].textContent = isEdit ? "AJUSTES DE INTERFAZ" : "NUEVA INTERFAZ";
    elements["subnet-dialog-title"].textContent = isEdit ? "Editar subred" : "Crear subred";
    elements["save-subnet"].textContent = isEdit ? "Guardar cambios" : "Crear subred";
    elements["subnet-id"].value = isEdit ? subnet.id : "";
    elements["subnet-name"].value = isEdit ? subnet.name : "";
    elements["subnet-cidr"].value = isEdit ? subnet.cidr : "";
    elements["subnet-cidr"].disabled = isEdit;
    elements["cidr-help"].textContent = isEdit
      ? "El CIDR no se puede modificar despues de crear la interfaz."
      : "La primera IP util se reserva para el servidor.";
    elements["subnet-endpoint"].value = isEdit ? subnet.endpoint_host : "";
    elements["subnet-dns"].value = isEdit ? subnet.dns : "";
    elements["subnet-extra-ips"].value = isEdit
      ? (subnet.extra_allowed_ips || []).join("\n")
      : "";
    renderAllowedSubnets(
      isEdit ? new Set(subnet.allowed_subnet_ids || []) : new Set(),
      isEdit ? subnet.id : null,
    );
    openDialog(elements["subnet-dialog"]);
    // Enfoca el nombre cuando el dialogo ya esta visible.
    window.setTimeout(() => elements["subnet-name"].focus(), 0);
  }

  // Renderiza las opciones de subredes permitidas para el formulario.
  function renderAllowedSubnets(selected, ownId) {
    const container = elements["allowed-subnets"];
    container.replaceChildren();
    if (state.subnets.length === 0) {
      const note = document.createElement("span");
      note.className = "field-hint";
      note.textContent = "Todavia no hay otras subredes disponibles.";
      container.appendChild(note);
      return;
    }

    // Crea una casilla de seleccion por cada subred disponible.
    state.subnets.forEach((subnet, index) => {
      const label = document.createElement("label");
      const input = document.createElement("input");
      const text = document.createElement("span");
      label.className = "check-option";
      input.type = "checkbox";
      input.value = subnet.id;
      input.id = `allowed-subnet-${index}`;
      input.checked = selected.has(subnet.id) || subnet.id === ownId;
      input.disabled = subnet.id === ownId;
      text.textContent = `${subnet.name} (${subnet.cidr})`;
      label.append(input, text);
      container.appendChild(label);
    });
  }

  // Valida el envio y guarda la creacion o edicion de una subred.
  function saveSubnet(event) {
    event.preventDefault();
    const submit = event.submitter || elements["save-subnet"];
    // Ejecuta todo el guardado asincrono mientras bloquea el control de envio.
    runBusy(submit, async () => {
      const mode = elements["subnet-form"].dataset.mode;
      // Extrae el identificador de cada casilla de subred marcada.
      const allowedSubnetIds = Array.from(
        elements["allowed-subnets"].querySelectorAll('input[type="checkbox"]:checked'),
        (input) => input.value,
      );
      const body = {
        name: elements["subnet-name"].value.trim(),
        endpoint_host: elements["subnet-endpoint"].value.trim(),
        dns: elements["subnet-dns"].value.trim(),
        allowed_subnet_ids: allowedSubnetIds,
        extra_allowed_ips: parseCidrs(elements["subnet-extra-ips"].value),
      };

      let result;
      if (mode === "edit") {
        body.subnet_id = elements["subnet-id"].value;
        result = await apiJson("/api/subnets/update", { method: "POST", body });
      } else {
        body.cidr = elements["subnet-cidr"].value.trim();
        result = await apiJson("/api/subnets/create", { method: "POST", body });
      }

      closeDialog("subnet-dialog");
      const subnetId = result && result.id ? result.id : body.subnet_id;
      await refreshAll(subnetId);
      if (mode === "edit" && Number(result && result.profiles_require_reexport) > 0) {
        showToast(
          `Cambios guardados. Reexporta ${result.profiles_require_reexport} perfiles.`,
          "success",
        );
      } else {
        showToast(mode === "edit" ? "Subred actualizada." : "Subred creada.", "success");
      }
    });
  }

  // Confirma y elimina una subred, actualizando despues toda la interfaz.
  function deleteSubnet(button, subnet) {
    const warning = subnet.peer_count
      ? `La subred contiene ${subnet.peer_count} peers y el servidor rechazara su borrado.`
      : "Esta accion elimina su interfaz y no se puede deshacer.";
    if (!window.confirm(`Eliminar la subred "${subnet.name}"?\n\n${warning}`)) return;

    // Ejecuta el borrado asincrono mientras mantiene bloqueado el boton.
    runBusy(button, async () => {
      await apiJson("/api/subnets/delete", {
        method: "POST",
        body: { subnet_id: subnet.id },
      });
      state.selectedSubnetId = null;
      await refreshAll();
      showToast("Subred eliminada.", "success");
    });
  }

  // Gestion y exportacion de peers

  // Prepara y abre el formulario para registrar un peer.
  function openPeerForm() {
    const subnet = getSubnet(state.selectedSubnetId);
    if (!subnet) {
      showToast("Selecciona una subred antes de registrar peers.", "error");
      return;
    }
    if (!subnet.active) {
      showToast("Enciende la subred antes de registrar peers.", "error");
      return;
    }
    elements["peer-form"].reset();
    elements["peer-subnet"].value = subnet.id;
    elements["peer-subnet-name"].value = `${subnet.name} (${subnet.cidr})`;
    elements["peer-ip-prefix"].textContent = subnetIpPrefix(subnet);
    openDialog(elements["peer-dialog"]);
    // Enfoca el nombre cuando el dialogo ya esta visible.
    window.setTimeout(() => elements["peer-name"].focus(), 0);
  }

  // Procesa el formulario y crea un peer en la subred seleccionada.
  function createPeer(event) {
    event.preventDefault();
    const submit = event.submitter || elements["peer-form"].querySelector('[type="submit"]');
    // Ejecuta la creacion asincrona mientras bloquea el control de envio.
    runBusy(submit, async () => {
      const body = {
        name: elements["peer-name"].value.trim(),
        subnet_id: elements["peer-subnet"].value,
      };
      const ip = composeIp(elements["peer-ip-prefix"].textContent, elements["peer-ip-octet"].value);
      if (ip) body.ip = ip;
      const localIp = elements["peer-local-ip"].value.trim();
      if (localIp) body.localip = localIp;
      const result = await apiJson("/api/peers/create", { method: "POST", body });
      closeDialog("peer-dialog");
      state.selectedSubnetId = body.subnet_id;
      await refreshAll(body.subnet_id);
      showToast(
        `Peer "${result && result.name ? result.name : body.name}" creado.`,
        "success",
      );
    });
  }

  // Delega la accion solicitada para el peer asociado al boton pulsado.
  function handlePeerAction(event) {
    const button = event.target.closest("[data-peer-action]");
    if (!button) return;
    // Localiza el peer cuyo nombre esta asociado al boton de accion.
    const peer = state.peers.find((item) => item.name === button.dataset.peerName);
    if (!peer) return;

    const action = button.dataset.peerAction;
    if (action === "move") {
      openMoveForm(peer);
      return;
    }
    if (action === "delete") {
      deletePeer(button, peer);
      return;
    }

    // Ejecuta la exportacion o copia solicitada mientras bloquea el boton.
    runBusy(button, async () => {
      if (action === "config") {
        await showPeerConfig(peer);
      } else if (action === "download") {
        await downloadPeer(peer);
      } else if (action === "base64") {
        const text = await apiText(`/api/export/modbase64?name=${encodeURIComponent(peer.name)}`);
        await copyText(text.trim());
        showToast("Base64 modificado copiado.", "success");
      } else if (action === "private") {
        const key = await apiText(`/api/peers/private?name=${encodeURIComponent(peer.name)}`);
        await copyText(key.trim());
        showToast("Clave privada copiada.", "success");
      }
    });
  }

  // Obtiene y muestra en un dialogo la configuracion de un peer.
  async function showPeerConfig(peer) {
    state.configText = await apiText(`/api/export/text?name=${encodeURIComponent(peer.name)}`);
    elements["config-title"].textContent = `Configuracion de ${peer.name}`;
    elements["config-output"].textContent = state.configText;
    openDialog(elements["config-dialog"]);
  }

  // Descarga como archivo la configuracion de un peer.
  async function downloadPeer(peer) {
    const response = await request(`/api/export/file?name=${encodeURIComponent(peer.name)}`, {
      headers: { Accept: "application/octet-stream" },
    });
    if (!response.ok) throw await responseError(response);

    const blob = await responseBlob(response);
    const filename = responseFilename(response, `${peer.name}.conf`);
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
    // Libera la URL temporal una vez iniciada la descarga.
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Archivo ${filename} descargado.`, "success");
  }

  // Prepara y abre el formulario para mover un peer.
  function openMoveForm(peer) {
    elements["move-name"].value = peer.name;
    elements["move-ip-octet"].value = "";
    fillSubnetSelect(elements["move-subnet"], peer.subnet_id);
    updateMoveIpPrefix();
    openDialog(elements["move-dialog"]);
  }

  // Sincroniza el prefijo bloqueado con la subred de destino.
  function updateMoveIpPrefix() {
    const subnet = getSubnet(elements["move-subnet"].value);
    elements["move-ip-prefix"].textContent = subnet ? subnetIpPrefix(subnet) : "";
  }

  // Procesa el traslado de un peer a otra subred.
  function movePeer(event) {
    event.preventDefault();
    const submit = event.submitter || elements["move-form"].querySelector('[type="submit"]');
    // Ejecuta el traslado asincrono mientras bloquea el control de envio.
    runBusy(submit, async () => {
      const body = {
        name: elements["move-name"].value,
        subnet_id: elements["move-subnet"].value,
      };
      const ip = composeIp(elements["move-ip-prefix"].textContent, elements["move-ip-octet"].value);
      if (ip) body.ip = ip;
      const result = await apiJson("/api/peers/move", { method: "POST", body });
      closeDialog("move-dialog");
      state.selectedSubnetId = body.subnet_id;
      await refreshAll(body.subnet_id);
      const reexport = Boolean(result && result.profiles_require_reexport);
      showToast(
        reexport ? "Peer movido. Reexporta su perfil." : "Peer actualizado.",
        "success",
      );
    });
  }

  // Confirma y elimina un peer, actualizando despues los datos.
  function deletePeer(button, peer) {
    if (!window.confirm(`Eliminar el peer "${peer.name}"? Esta accion no se puede deshacer.`)) return;
    // Ejecuta el borrado asincrono mientras mantiene bloqueado el boton.
    runBusy(button, async () => {
      await apiJson("/api/peers/delete", {
        method: "POST",
        body: { name: peer.name },
      });
      await refreshAll(state.selectedSubnetId);
      showToast("Peer eliminado.", "success");
    });
  }

  // Diagnostico de conectividad

  // Ejecuta y presenta el diagnostico de conectividad de una subred.
  async function runPing(subnetId) {
    const subnet = getSubnet(subnetId);
    if (!subnet) return;
    state.pingSubnetId = subnetId;
    elements["ping-title"].textContent = `Ping de ${subnet.name}`;
    elements["ping-results"].innerHTML = '<div class="loading-line">Comprobando conectividad...</div>';
    openDialog(elements["ping-dialog"]);

    try {
      const payload = await apiJson(`/api/ping?subnet_id=${encodeURIComponent(subnetId)}`);
      if (!Array.isArray(payload)) {
        throw new Error("La API devolvio un diagnostico invalido.");
      }
      renderPing(payload);
    } catch (error) {
      elements["ping-results"].innerHTML = `<div class="ping-empty">${escapeHtml(error.message)}</div>`;
      throw error;
    }
  }

  // Renderiza en una tabla los resultados del diagnostico de ping.
  function renderPing(results) {
    if (results.length === 0) {
      elements["ping-results"].innerHTML = '<div class="ping-empty">No hay peers en esta subred.</div>';
      return;
    }

    // Convierte cada resultado de ping en una fila de la tabla.
    elements["ping-results"].innerHTML = `
      <table class="ping-table">
        <thead><tr><th>Peer</th><th>IP WireGuard</th><th>Latencia WG</th><th>IP local</th><th>Latencia local</th></tr></thead>
        <tbody>
          ${results.map((result) => `
            <tr>
              <td><strong>${escapeHtml(result.name)}</strong></td>
              <td><code>${escapeHtml(result.wireguard_ip)}</code></td>
              <td>${latencyBadge(result.wireguard_latency_ms)}</td>
              <td>${result.local_ip ? `<code>${escapeHtml(result.local_ip)}</code>` : "-"}</td>
              <td>${result.local_ip ? latencyBadge(result.local_latency_ms) : "-"}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  // Formatea una latencia como indicador de estado HTML.
  function latencyBadge(value) {
    const latency = Number(value);
    if (!Number.isFinite(latency) || latency < 0) {
      return '<span class="latency offline">Sin respuesta</span>';
    }
    const formatted = latency < 10 ? latency.toFixed(2) : latency.toFixed(1);
    return `<span class="latency ok">${formatted} ms</span>`;
  }

  // Ayudas de datos y formato

  // Rellena un selector de subredes y restaura su seleccion.
  function fillSubnetSelect(select, selectedId) {
    const fragment = document.createDocumentFragment();
    // Agrega al selector una opcion descriptiva por cada subred.
    state.subnets.forEach((subnet) => {
      fragment.appendChild(new Option(`${subnet.name} (${subnet.cidr})`, subnet.id));
    });
    select.replaceChildren(fragment);
    if (selectedId && getSubnet(selectedId)) select.value = selectedId;
  }

  // Obtiene los tres primeros octetos usados como prefijo fijo en el panel.
  function subnetIpPrefix(subnet) {
    return `${String(subnet.server_ip).split(".").slice(0, 3).join(".")}.`;
  }

  // Une el prefijo bloqueado con un ultimo octeto opcional y validado.
  function composeIp(prefix, rawOctet) {
    const value = String(rawOctet || "").trim();
    if (!value) return null;
    if (!/^\d{1,3}$/.test(value) || Number(value) > 255) {
      throw new Error("El ultimo octeto debe ser un numero entre 0 y 255.");
    }
    return `${prefix}${Number(value)}`;
  }

  // Separa, normaliza y elimina duplicados de una lista de CIDR.
  function parseCidrs(value) {
    // Limpia cada entrada y descarta las que quedan vacias.
    return Array.from(new Set(
      value
        .split(/[\n,]+/)
        .map((item) => item.trim())
        .filter(Boolean),
    ));
  }

  // Busca una subred por su identificador.
  function getSubnet(id) {
    // Devuelve la subred coincidente o un valor nulo si no existe.
    return state.subnets.find((subnet) => subnet.id === id) || null;
  }

  // Abrevia una clave larga para mostrarla en la tabla.
  function shortKey(value) {
    const text = String(value || "");
    if (text.length <= 16) return text || "-";
    return `${text.slice(0, 8)}...${text.slice(-6)}`;
  }

  // Dialogos y controles ocupados

  // Abre un dialogo con soporte para navegadores sin showModal.
  function openDialog(dialog) {
    if (dialog.open) return;
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
  }

  // Cierra el dialogo indicado con un mecanismo compatible.
  function closeDialog(id) {
    const dialog = document.getElementById(id);
    if (!dialog) return;
    if (typeof dialog.close === "function" && dialog.open) dialog.close();
    else dialog.removeAttribute("open");
  }

  // Ejecuta una tarea protegiendo el control contra activaciones repetidas.
  async function runBusy(control, callback) {
    if (!control || control.dataset.busy === "true") return;
    const wasDisabled = control.disabled;
    control.dataset.busy = "true";
    control.disabled = true;
    try {
      await callback();
    } catch (error) {
      reportError(error);
    } finally {
      delete control.dataset.busy;
      if (!state.sessionExpired) control.disabled = wasDisabled;
    }
  }

  // Transporte HTTP y lectura de respuestas

  // Realiza una solicitud autenticada con control de tiempo y sesion.
  async function request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (!headers.has("Accept")) headers.set("Accept", "application/json");

    const controller = options.signal ? null : new AbortController();
    // Programa la cancelacion de solicitudes que superen el tiempo limite.
    const timeoutId = controller
      ? window.setTimeout(() => controller.abort(), 60000)
      : null;

    const init = {
      ...options,
      credentials: "same-origin",
      headers,
      signal: options.signal || controller.signal,
    };
    if (options.body && typeof options.body !== "string") {
      init.body = JSON.stringify(options.body);
      headers.set("Content-Type", "application/json");
    }

    const method = String(init.method || "GET").toUpperCase();
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      headers.set("X-CSRF-Token", csrfToken || "");
    }

    let response;
    try {
      response = await fetch(path, init);
    } catch (error) {
      if (timeoutId !== null) window.clearTimeout(timeoutId);
      if (error && error.name === "AbortError") {
        throw new Error(
          "La solicitud excedio el tiempo limite. Actualiza los datos antes de reintentar.",
        );
      }
      throw new Error("No se pudo conectar con el servidor.");
    }
    if (timeoutId !== null) responseTimeouts.set(response, timeoutId);

    if (response.status === 401) {
      clearResponseTimeout(response);
      expireSession();
      throw new SessionExpiredError("La sesion ha expirado.");
    }
    if (response.status === 403) {
      clearResponseTimeout(response);
      expireSession();
      throw new SessionExpiredError("La sesion ha cambiado. Vuelve a identificarte.");
    }
    return response;
  }

  // Solicita una respuesta JSON y normaliza sus errores.
  async function apiJson(path, options) {
    const response = await request(path, options);
    const text = await responseText(response);
    if (!response.ok) throw errorFromText(response.status, text);
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch (error) {
      throw new Error("El servidor devolvio JSON invalido.");
    }
  }

  // Solicita texto y admite las envolturas JSON conocidas por la API.
  async function apiText(path, options) {
    const response = await request(path, options);
    const text = await responseText(response);
    if (!response.ok) throw errorFromText(response.status, text);

    const contentType = response.headers.get("Content-Type") || "";
    if (contentType.includes("application/json") && text) {
      try {
        const payload = JSON.parse(text);
        if (typeof payload === "string") return payload;
        if (payload && typeof payload.private_key === "string") return payload.private_key;
        if (payload && typeof payload.text === "string") return payload.text;
      } catch (error) {
        throw new Error("El servidor devolvio texto invalido.");
      }
    }
    return text;
  }

  // Convierte una respuesta HTTP fallida en un error descriptivo.
  async function responseError(response) {
    const text = await responseText(response);
    return errorFromText(response.status, text);
  }

  // Lee el texto de una respuesta y libera su temporizador asociado.
  async function responseText(response) {
    try {
      return await response.text();
    } catch (error) {
      if (error && error.name === "AbortError") {
        throw new Error("La respuesta excedio el tiempo limite.");
      }
      throw error;
    } finally {
      clearResponseTimeout(response);
    }
  }

  // Lee el contenido binario y libera su temporizador asociado.
  async function responseBlob(response) {
    try {
      return await response.blob();
    } catch (error) {
      if (error && error.name === "AbortError") {
        throw new Error("La descarga excedio el tiempo limite.");
      }
      throw error;
    } finally {
      clearResponseTimeout(response);
    }
  }

  // Cancela y elimina el temporizador asociado a una respuesta.
  function clearResponseTimeout(response) {
    const timeoutId = responseTimeouts.get(response);
    if (timeoutId !== undefined) {
      window.clearTimeout(timeoutId);
      responseTimeouts.delete(response);
    }
  }

  // Construye un error usando el mensaje devuelto por la API si existe.
  function errorFromText(status, text) {
    if (text) {
      try {
        const payload = JSON.parse(text);
        if (payload && payload.error) return new Error(String(payload.error));
      } catch (error) {
        if (error instanceof SyntaxError) return new Error(text);
      }
    }
    return new Error(`Error HTTP ${status}`);
  }

  // Obtiene un nombre de archivo seguro desde las cabeceras de respuesta.
  function responseFilename(response, fallback) {
    const disposition = response.headers.get("Content-Disposition") || "";
    const utfMatch = disposition.match(/filename\*=UTF-8''([^;]+)/i);
    const plainMatch = disposition.match(/filename="?([^";]+)"?/i);
    let filename = fallback;
    try {
      if (utfMatch) filename = decodeURIComponent(utfMatch[1]);
      else if (plainMatch) filename = plainMatch[1];
    } catch (error) {
      filename = fallback;
    }
    return filename.replace(/[\\/]/g, "_") || fallback;
  }

  // Sesion, avisos y portapapeles

  // Marca la sesion como expirada y muestra el aviso correspondiente.
  function expireSession() {
    if (state.sessionExpired) return;
    state.sessionExpired = true;
    elements["session-expired"].hidden = false;
  }

  // Presenta errores no relacionados con una sesion ya expirada.
  function reportError(error) {
    if (error instanceof SessionExpiredError) return;
    showToast(error && error.message ? error.message : "Se produjo un error inesperado.", "error");
  }

  // Crea una notificacion temporal con cierre manual y automatico.
  function showToast(message, type = "success") {
    const toast = document.createElement("div");
    const text = document.createElement("span");
    const close = document.createElement("button");
    toast.className = `toast ${type}`;
    text.textContent = String(message);
    close.type = "button";
    close.setAttribute("aria-label", "Cerrar aviso");
    close.textContent = "x";
    // Elimina la notificacion cuando se pulsa su boton de cierre.
    close.addEventListener("click", () => toast.remove());
    toast.append(text, close);
    elements["toast-region"].appendChild(toast);
    // Retira automaticamente la notificacion tras el plazo de su tipo.
    window.setTimeout(() => toast.remove(), type === "error" ? 8000 : 4500);
  }

  // Copia texto al portapapeles con una alternativa para navegadores antiguos.
  async function copyText(text) {
    if (!text) throw new Error("No hay contenido para copiar.");
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return;
      } catch (error) {
        // Continua con la alternativa para permisos o contextos restringidos.
      }
    }

    // Usa una seleccion temporal cuando Clipboard API no esta disponible.
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "0";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    const activeElement = document.activeElement;
    area.select();
    area.setSelectionRange(0, area.value.length);
    const copied = document.execCommand("copy");
    area.remove();
    if (activeElement && typeof activeElement.focus === "function") activeElement.focus();
    if (!copied) throw new Error("El navegador no permitio copiar el contenido.");
  }

  // Tema visual y seguridad al generar HTML

  // Alterna el tema explicito y conserva la preferencia local.
  function toggleTheme() {
    const dark = currentThemeIsDark();
    const next = dark ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("wg-admin-theme", next);
    } catch (error) {}
    updateThemeButton();
  }

  // Determina si el tema efectivo actual es oscuro.
  function currentThemeIsDark() {
    const explicit = document.documentElement.dataset.theme;
    return explicit
      ? explicit === "dark"
      : window.matchMedia("(prefers-color-scheme: dark)").matches;
  }

  // Actualiza el texto accesible del control de cambio de tema.
  function updateThemeButton() {
    const dark = currentThemeIsDark();
    elements["theme-toggle"].textContent = dark ? "Modo claro" : "Modo oscuro";
    elements["theme-toggle"].setAttribute(
      "aria-label",
      dark ? "Cambiar a tema claro" : "Cambiar a tema oscuro",
    );
  }

  // Escapa caracteres especiales antes de insertar contenido en HTML.
  function escapeHtml(value) {
    // Sustituye cada caracter sensible por su entidad HTML segura.
    return String(value == null ? "" : value).replace(/[&<>"']/g, (character) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#039;",
    })[character]);
  }
})();
