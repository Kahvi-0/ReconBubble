(function () {
  const mapData = window.CHECKLIST_MAP_DATA || { nodes: [], edges: [], vuln_branches: [] };
  const initialMapName = window.CHECKLIST_MAP_NAME || 'authenticated';
  const container = document.getElementById('mindmap-editor');
  if (!container || !window.cytoscape) return;

  function toSlug(s) {
    return String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  }

  // State objects spread the raw DB row first so every field present in the
  // database (note/commands/sources/position/anything added later) survives
  // a save round-trip even when the form has no input for it.
  const state = {
    mapName: initialMapName,
    title: mapData.title || '',
    phase_label: mapData.phase_label || 'Enumeration',
    selected: null,
    button_labels: { ...(mapData.button_labels || {}) },
    nodes: (mapData.nodes || []).map((n, i) => ({
      ...n,
      kind: 'base',
      key: n.key || `node_${i}`,
      label: n.label || n.key || `Node ${i}`,
      color_start: n.color_start || '#4a4a4a',
      color_end: n.color_end || '#2f2f2f',
      initial: n.initial === 1 || n.initial === true,
      exploit_text: n.exploit_text || 'Exploitation notes',
      note: n.note || '',
      commands: Array.isArray(n.commands) ? n.commands : [],
      sources: Array.isArray(n.sources) ? n.sources : [],
      position: n.position || null,
    })),
    branches: (mapData.vuln_branches || []).map((b, i) => ({
      ...b,
      kind: 'branch',
      id: b.id || b.option_key || toSlug(b.label) || `branch_${i}`,
      parent_id: b.parent_id || b.parent_key || '',
      label: b.label || b.option_key || b.id || `Branch ${i}`,
      title: b.title || b.label || b.id || `Branch ${i}`,
      text: b.text || '',
      note: b.note || '',
      commands: Array.isArray(b.commands) ? b.commands : [],
      sources: Array.isArray(b.sources) ? b.sources : [],
      position: b.position || null,
    })),
    edges: (mapData.edges || []).map((e) => ({ from: e.from, to: e.to, label: e.label || '' })),
  };

  const refs = {
    mapName: document.getElementById('mapName'),
    mapTitle: document.getElementById('mapTitle'),
    phaseLabel: document.getElementById('phaseLabel'),
    fType: document.getElementById('fType'),
    fId: document.getElementById('fId'),
    fLabel: document.getElementById('fLabel'),
    fParent: document.getElementById('fParent'),
    fColorStart: document.getElementById('fColorStart'),
    fColorEnd: document.getElementById('fColorEnd'),
    fInitial: document.getElementById('fInitial'),
    fShowExploit: document.getElementById('fShowExploit'),
    fText: document.getElementById('fText'),
    fNote: document.getElementById('fNote'),
    fNotePreview: document.getElementById('fNotePreview'),
    fSources: document.getElementById('fSources'),
    blUnchecked: document.getElementById('blUnchecked'),
    blVuln: document.getElementById('blVuln'),
    blNotVuln: document.getElementById('blNotVuln'),
    nblUnchecked: document.getElementById('nblUnchecked'),
    nblVuln: document.getElementById('nblVuln'),
    nblNotVuln: document.getElementById('nblNotVuln'),
    edgeFrom: document.getElementById('edgeFrom'),
    edgeTo: document.getElementById('edgeTo'),
    edgeLabel: document.getElementById('edgeLabel'),
    addNodeBtn: document.getElementById('addNodeBtn'),
    addBranchBtn: document.getElementById('addBranchBtn'),
    addEdgeBtn: document.getElementById('addEdgeBtn'),
    deleteBtn: document.getElementById('deleteBtn'),
    autoLayoutBtn: document.getElementById('autoLayoutBtn'),
    saveBtn: document.getElementById('saveBtn'),
  };

  const cy = cytoscape({
    container,
    elements: [],
    style: [
      { selector: 'node', style: { label: 'data(label)', color: '#fff', 'text-wrap': 'wrap', 'text-max-width': 220, 'text-valign': 'center', 'text-halign': 'center', 'font-size': 11, width: 'label', 'padding': 18, height: 'label', shape: 'round-rectangle', 'background-color': '#4a4a4a', 'border-width': 1, 'border-color': '#777' } },
      { selector: 'node[kind = "base"]', style: { 'background-color': 'data(color_start)' } },
      { selector: 'node[kind = "branch"]', style: { 'background-color': '#546e7a' } },
      { selector: 'node[initial = 1]', style: { 'border-color': '#ffd166', 'border-width': 3 } },
      { selector: 'edge', style: { width: 2, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'line-color': '#888', 'target-arrow-color': '#888', label: 'data(label)', 'font-size': 10, color: '#ddd' } },
    ],
    wheelSensitivity: 0.25,
  });
  window.__cy = cy; // internal edit mode: expose for debugging/automation

  function graphElements() {
    const els = [];
    for (const n of state.nodes) {
      els.push({ data: { id: `n:${n.key}`, kind: 'base', key: n.key, label: n.label, color_start: n.color_start, initial: n.initial ? 1 : 0 }, position: n.position || undefined });
    }
    for (const b of state.branches) {
      els.push({ data: { id: `b:${b.id}`, kind: 'branch', idkey: b.id, label: b.title }, position: b.position || undefined });
      const parentBranch = state.branches.find((x) => x.id === b.parent_id);
      const source = parentBranch ? `b:${parentBranch.id}` : `n:${b.parent_id}`;
      if (b.parent_id) els.push({ data: { id: `auto:${source}:${b.id}`, source, target: `b:${b.id}`, label: '' } });
    }
    for (const e of state.edges) {
      els.push({ data: { id: `m:${e.from}:${e.to}:${e.label || ''}`, source: `n:${e.from}`, target: `n:${e.to}`, label: e.label || '' } });
    }
    return els;
  }

  // Tidy tree layout: every box sits directly under its parent, parents are
  // centered over their children, and rows are compact. Replaces the old
  // sparse breadthfirst scatter so the graph reads top to bottom.
  function tidyLayout() {
    if (!cy.nodes().nonempty()) return;
    const ids = cy.nodes().map((n) => n.id());
    const idset = new Set(ids);
    const kids = {};
    const parentOf = {};
    const link = (pid, cid) => {
      if (pid === cid || !idset.has(pid) || !idset.has(cid)) return;
      (kids[pid] = kids[pid] || []).push(cid);
      if (!(cid in parentOf)) parentOf[cid] = pid;
    };
    for (const e of state.edges) link(`n:${e.from}`, `n:${e.to}`);
    for (const b of state.branches) {
      if (!b.parent_id) continue;
      const pid = state.branches.some((x) => x.id === b.parent_id) ? `b:${b.parent_id}` : `n:${b.parent_id}`;
      link(pid, `b:${b.id}`);
    }
    // Box sizes come from the real rendered geometry: the elements were just
    // added to cy, so their label dimensions (width/height: label, wrap at
    // 220px, 18px padding) are already computed and boundingBox() is the true
    // footprint. Measuring (instead of estimating) guarantees no overlap even
    // for long labels. estSize is only a fallback for unmeasurable boxes.
    const realSize = {};
    ids.forEach((id) => {
      const el = cy.getElementById(id);
      if (el.nonempty()) {
        const bb = el.boundingBox();
        realSize[id] = { w: Math.max(1, bb.w), h: Math.max(1, bb.h) };
      }
    });
    const estSize = (id) => {
      if (realSize[id]) return realSize[id];
      const label = String(cy.getElementById(id).data('label') || '');
      const px = label.length * 6.1;
      const w = Math.min(256, Math.max(84, Math.min(220, px) + 36));
      const lines = Math.max(1, Math.ceil(px / 220));
      return { w, h: lines * 14 + 40 };
    };
    let maxH = 0;
    ids.forEach((id) => { maxH = Math.max(maxH, estSize(id).h); });
    const ROWH = maxH + 52;
    const XGAP = 30;
    // Width each subtree must reserve: max(own box, children span). Reserving
    // the parent's own width keeps wide parents from overlapping neighbours.
    const memoW = {};
    const visiting = new Set();
    const subW = (id) => {
      if (memoW[id] != null) return memoW[id];
      if (visiting.has(id)) return 90; // cycle guard
      visiting.add(id);
      const ch = (kids[id] || []).filter((c) => idset.has(c) && c !== id);
      let w = estSize(id).w;
      if (ch.length) {
        let span = 0;
        ch.forEach((c, i) => { span += subW(c) + (i ? XGAP : 0); });
        w = Math.max(w, span);
      }
      visiting.delete(id);
      memoW[id] = w;
      return w;
    };
    const pos = {};
    const done = new Set();
    const place = (id, depth, slotX, slotW) => {
      if (done.has(id)) return pos[id];
      done.add(id);
      const ch = (kids[id] || []).filter((c) => idset.has(c) && c !== id);
      if (ch.length) {
        const reqs = ch.map((c) => subW(c));
        const span = reqs.reduce((a, c) => a + c, 0) + XGAP * (ch.length - 1);
        let cx = slotX + Math.max(0, (slotW - span) / 2);
        for (let i = 0; i < ch.length; i++) {
          place(ch[i], depth + 1, cx, reqs[i]);
          cx += reqs[i] + XGAP;
        }
      }
      pos[id] = { x: slotX + slotW / 2, y: depth * ROWH };
      return pos[id];
    };
    let rx = 0;
    ids.filter((id) => !(id in parentOf) || !idset.has(parentOf[id])).forEach((r) => {
      const w = subW(r);
      place(r, 0, rx, w);
      rx += w + XGAP;
    });
    ids.forEach((id) => { if (!done.has(id)) { const w = subW(id); place(id, 0, rx, w); rx += w + XGAP; } }); // cycle fallback
    cy.nodes().forEach((n) => { if (pos[n.id()]) n.position(pos[n.id()]); });
    cy.fit(undefined, 40);
  }

  const anyPositions = () => state.nodes.some((n) => n.position) || state.branches.some((b) => b.position);

  function rebuild(opts) {
    opts = opts || {};
    if (!opts.forceLayout) {
      const prev = {};
      cy.nodes().forEach((n) => { prev[n.id()] = n.position(); });
      state.nodes.forEach((n) => {
        if (!n.position && prev[`n:${n.key}`]) n.position = prev[`n:${n.key}`];
      });
      state.branches.forEach((b) => {
        if (!b.position && prev[`b:${b.id}`]) b.position = prev[`b:${b.id}`];
      });
      // Anything still unpositioned (freshly added, or saved without a
      // position) goes to the right of the current layout so it stays visible.
      const unplaced = state.nodes.filter((n) => !n.position).concat(state.branches.filter((b) => !b.position));
      // Park only when an existing layout is present to park next to. When
      // nothing has a position yet (fresh load with no saved positions) we
      // must NOT park: that would put every box at one point and the
      // anyPositions() check below would then skip the tidy layout, leaving
      // the whole map piled into a single overlapping clump.
      if (unplaced.length && anyPositions()) {
        const bb = cy.elements().boundingBox();
        unplaced.forEach((el) => { el.position = { x: bb.x2 + 120, y: bb.y1 + 40 }; });
      }
    }
    cy.elements().remove();
    cy.add(graphElements());
    if (opts.forceLayout || !anyPositions()) tidyLayout();
    else if (opts.fit) cy.fit(undefined, 40);
  }

  function joinLines(arr) {
    return (Array.isArray(arr) ? arr : []).map((s) => String(s || '')).filter((s) => s.trim()).join('\n');
  }

  // Per-box button label overrides (base boxes only). Resolution on the view
  // page: node.button_labels[key] -> map button_labels[key] -> built-in
  // default. A blank per-box input means "use the map label", so the
  // placeholder always shows what the box would currently render.
  const DEFAULT_BTN_LABELS = { unchecked: 'Unchecked', vuln: 'Vulnerable', not_vuln: 'Not Vulnerable' };

  function mapLabelFor(k) {
    return String((state.button_labels || {})[k] || '').trim() || DEFAULT_BTN_LABELS[k];
  }

  const NODE_LABEL_INPUTS = [
    [refs.nblUnchecked, 'unchecked'],
    [refs.nblVuln, 'vuln'],
    [refs.nblNotVuln, 'not_vuln'],
  ];

  function refreshNodeLabelPlaceholders() {
    NODE_LABEL_INPUTS.forEach(([el, k]) => { if (el) el.placeholder = mapLabelFor(k); });
  }

  // Live Markdown preview for the how-to note (rendered by md_render.js).
  function renderPreview() {
    const raw = String(refs.fNote.value || '');
    refs.fNotePreview.innerHTML = window.mdToHtml ? window.mdToHtml(raw) : '';
  }

  function fillForm(sel) {
    refs.fType.value = '';
    refs.fId.value = '';
    refs.fLabel.value = '';
    refs.fParent.value = '';
    refs.fColorStart.value = '';
    refs.fColorEnd.value = '';
    refs.fInitial.checked = false;
    refs.fShowExploit.checked = false;
    refs.fText.value = '';
    refs.fNote.value = '';
    refs.fSources.value = '';
    renderPreview();
    NODE_LABEL_INPUTS.forEach(([el]) => {
      el.value = '';
      el.disabled = true; // base boxes only — branches have no status buttons
    });
    if (!sel) return;
    if (sel.kind === 'base') {
      refs.fType.value = 'base';
      refs.fId.value = sel.key;
      refs.fLabel.value = sel.label;
      refs.fColorStart.value = sel.color_start;
      refs.fColorEnd.value = sel.color_end;
      refs.fInitial.checked = !!sel.initial;
      refs.fText.value = sel.exploit_text || '';
      NODE_LABEL_INPUTS.forEach(([el, k]) => {
        el.disabled = false;
        el.value = String(((sel.button_labels || {})[k]) || '');
      });
      refreshNodeLabelPlaceholders();
    } else {
      refs.fType.value = 'branch';
      refs.fId.value = sel.id;
      refs.fLabel.value = sel.label;
      refs.fParent.value = sel.parent_id;
      // Legacy maps predate the flag: sccm_unauth children showed the
      // Exploitable checkbox by default, so a missing flag means "on" there.
      refs.fShowExploit.checked = sel.show_exploit === 1 || sel.show_exploit === true || (sel.show_exploit == null && sel.parent_id === 'sccm_unauth');
      refs.fText.value = sel.text || '';
    }
    refs.fNote.value = sel.note || '';
    refs.fSources.value = joinLines(sel.sources);
    renderPreview();
  }

  function selectedModel() {
    if (!state.selected) return null;
    if (state.selected.kind === 'base') return state.nodes.find((n) => n.key === state.selected.key) || null;
    return state.branches.find((b) => b.id === state.selected.id) || null;
  }

  function bindUI() {
    refs.mapName.onchange = (ev) => { window.location.href = `/checklist/edit?map_name=${ev.target.value}`; };
    refs.mapTitle.oninput = (ev) => { state.title = ev.target.value; };
    refs.phaseLabel.oninput = (ev) => { state.phase_label = ev.target.value; };

    // Map-level vulnerability-button labels shown on the view page.
    [
      [refs.blUnchecked, 'unchecked'],
      [refs.blVuln, 'vuln'],
      [refs.blNotVuln, 'not_vuln'],
    ].forEach(([el, k]) => {
      el.value = state.button_labels[k] || '';
      el.oninput = (ev) => {
        state.button_labels[k] = ev.target.value;
        // Keep the per-box placeholders in sync with the fallback they show.
        refreshNodeLabelPlaceholders();
      };
    });
    refreshNodeLabelPlaceholders();

    // New boxes are pushed with position:null; rebuild() either lets the
    // tidy layout place them (no saved positions) or parks them to the
    // right of the current layout so they stay visible.
    refs.addNodeBtn.onclick = () => {
      const key = `node_${Date.now()}`;
      state.nodes.push({ kind: 'base', key, label: key, color_start: '#4a4a4a', color_end: '#2f2f2f', initial: false, exploit_text: 'Exploitation notes', note: '', commands: [], sources: [], position: null });
      rebuild({ fit: true });
    };

    refs.addBranchBtn.onclick = () => {
      const id = `branch_${Date.now()}`;
      state.branches.push({ kind: 'branch', id, parent_id: '', label: id, title: id, text: '', note: '', show_exploit: false, commands: [], sources: [], position: null });
      rebuild({ fit: true });
    };

    refs.addEdgeBtn.onclick = () => {
      const from = (refs.edgeFrom.value || '').trim();
      const to = (refs.edgeTo.value || '').trim();
      const label = refs.edgeLabel.value || '';
      if (!from || !to) return;
      state.edges.push({ from, to, label });
      rebuild({ fit: true });
    };

    refs.deleteBtn.onclick = () => {
      const sel = selectedModel();
      if (!sel) return;
      if (sel.kind === 'base') {
        state.nodes = state.nodes.filter((n) => n.key !== sel.key);
        state.edges = state.edges.filter((e) => e.from !== sel.key && e.to !== sel.key);
        state.branches = state.branches.filter((b) => b.parent_id !== sel.key);
      } else {
        state.branches = state.branches.filter((b) => b.id !== sel.id && b.parent_id !== sel.id);
      }
      state.selected = null;
      fillForm(null);
      rebuild({ fit: true });
    };

    // Re-run the tidy tree arrangement: clears every saved/dragged position
    // and lays the graph out again with children directly under parents.
    refs.autoLayoutBtn.onclick = () => {
      state.nodes.forEach((n) => { n.position = null; });
      state.branches.forEach((b) => { b.position = null; });
      rebuild({ forceLayout: true });
    };

    refs.saveBtn.onclick = async () => {
      // Spread the state object so every DB field round-trips, drop the
      // synthetic `kind` helper, and normalize the how-to fields so an
      // intentionally cleared field is saved as present-but-empty (the server
      // backfill only fills keys that are missing entirely).
      const cleanNode = (n) => {
        const { kind, button_labels: _bl, ...rest } = n;
        const el = cy.getElementById(`n:${n.key}`);
        const nl = Object.fromEntries(
          Object.entries(n.button_labels || {})
            .map(([k, v]) => [k, String(v || '').trim()])
            .filter(([, v]) => v)
        );
        return {
          ...rest,
          ...(Object.keys(nl).length ? { button_labels: nl } : {}),
          key: n.key,
          label: n.label,
          color_start: n.color_start,
          color_end: n.color_end,
          initial: n.initial ? 1 : 0,
          exploit_text: n.exploit_text || 'Exploitation notes',
          note: String(n.note || '').trim(),
          commands: (Array.isArray(n.commands) ? n.commands : []).map((s) => String(s).trim()).filter(Boolean),
          sources: (Array.isArray(n.sources) ? n.sources : []).map((s) => String(s).trim()).filter(Boolean),
          position: el.nonempty() ? el.position() : n.position,
        };
      };
      const cleanBranch = (b) => {
        const { kind, ...rest } = b;
        const el = cy.getElementById(`b:${b.id}`);
        return {
          ...rest,
          id: b.id,
          parent_id: b.parent_id,
          label: b.label,
          title: b.title,
          // Always emitted explicitly so a saved map never falls back to the
          // legacy sccm_unauth default.
          show_exploit: b.show_exploit ? 1 : 0,
          text: String(b.text || '').trim(),
          note: String(b.note || '').trim(),
          commands: (Array.isArray(b.commands) ? b.commands : []).map((s) => String(s).trim()).filter(Boolean),
          sources: (Array.isArray(b.sources) ? b.sources : []).map((s) => String(s).trim()).filter(Boolean),
          position: el.nonempty() ? el.position() : b.position,
        };
      };
      const payload = {
        title: state.title,
        phase_label: state.phase_label,
        button_labels: {
          unchecked: (state.button_labels.unchecked || '').trim() || 'Unchecked',
          vuln: (state.button_labels.vuln || '').trim() || 'Vulnerable',
          not_vuln: (state.button_labels.not_vuln || '').trim() || 'Not Vulnerable',
        },
        nodes: state.nodes.map(cleanNode),
        edges: state.edges,
        vuln_branches: state.branches.map(cleanBranch),
      };
      const r = await fetch(`/api/checklist-map/${state.mapName}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      // Stay on the editor page so saves happen as-you-go: flash the button
      // instead of redirecting to the demo view.
      const oldText = refs.saveBtn.textContent;
      refs.saveBtn.textContent = r.ok ? 'Saved \u2713' : 'Save failed';
      refs.saveBtn.disabled = true;
      setTimeout(() => {
        refs.saveBtn.textContent = oldText;
        refs.saveBtn.disabled = false;
      }, 1500);
    };

    const applySelected = () => {
      const sel = selectedModel();
      if (!sel) return;
      if (sel.kind === 'base') {
        sel.key = (refs.fId.value || '').trim() || sel.key;
        sel.label = refs.fLabel.value || sel.label;
        sel.color_start = refs.fColorStart.value || sel.color_start;
        sel.color_end = refs.fColorEnd.value || sel.color_end;
        sel.initial = !!refs.fInitial.checked;
        sel.exploit_text = refs.fText.value || '';
        // Per-box button label overrides: blank input = no override (the
        // view page falls back to the map-level label).
        const nl = {};
        NODE_LABEL_INPUTS.forEach(([el, k]) => {
          const v = String(el.value || '').trim();
          if (v) nl[k] = v;
        });
        sel.button_labels = nl;
      } else {
        sel.id = (refs.fId.value || '').trim() || sel.id;
        sel.label = refs.fLabel.value || sel.label;
        sel.title = refs.fLabel.value || sel.title;
        sel.parent_id = (refs.fParent.value || '').trim();
        sel.show_exploit = !!refs.fShowExploit.checked;
        sel.text = refs.fText.value || '';
      }
      sel.note = refs.fNote.value || '';
      sel.sources = refs.fSources.value.split('\n').map((s) => s.trim()).filter(Boolean);
      renderPreview();
      rebuild();
    };

    [refs.fId, refs.fLabel, refs.fParent, refs.fColorStart, refs.fColorEnd, refs.fText, refs.fNote, refs.fSources, refs.nblUnchecked, refs.nblVuln, refs.nblNotVuln].forEach((el) => {
      el.oninput = applySelected;
    });
    refs.fInitial.onchange = applySelected;
    refs.fShowExploit.onchange = applySelected;
    // Legacy behavior: boxes under the SCCM unauth node show the Exploitable
    // checkbox by default. Pre-check when a branch's parent is set there so
    // newly added boxes behave like the built-in ones.
    refs.fParent.onchange = () => {
      const sel = selectedModel();
      if (sel && sel.kind === 'branch' && (refs.fParent.value || '').trim() === 'sccm_unauth') {
        refs.fShowExploit.checked = true;
        applySelected();
      }
    };
  }

  cy.on('tap', 'node', (evt) => {
    const data = evt.target.data();
    if (String(data.id || '').startsWith('n:')) {
      const key = String(data.id).slice(2);
      state.selected = { kind: 'base', key };
    } else if (String(data.id || '').startsWith('b:')) {
      const id = String(data.id).slice(2);
      state.selected = { kind: 'branch', id };
    } else {
      state.selected = null;
    }
    fillForm(selectedModel());
  });

  cy.on('tap', (evt) => {
    if (evt.target === cy) {
      state.selected = null;
      fillForm(null);
    }
  });

  bindUI();
  rebuild();
  fillForm(null);
})();
