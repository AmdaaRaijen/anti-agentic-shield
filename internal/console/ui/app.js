(() => {
  'use strict';

  let csrfToken = '';
  let sse = null;
  let paused = false;
  let pollTimer = null;
  const allEvents = [];
  const MAX_FEED = 300;

  const $ = (id) => document.getElementById(id);

  async function api(path, opts = {}) {
    const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
    if (opts.method && opts.method !== 'GET' && csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }
    const res = await fetch(path, { credentials: 'same-origin', ...opts, headers });
    let data = {};
    try { data = await res.json(); } catch (_) {}
    return { ok: res.ok && data.ok !== false, status: res.status, data };
  }

  function showLogin(msg) {
    stopLive();
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    const err = $('login-error');
    if (msg) {
      err.textContent = msg;
      err.classList.remove('hidden');
    } else {
      err.classList.add('hidden');
    }
  }

  function showApp() {
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    refreshAll();
    loadNotifications();
    loadRecentEvents();
    startSSE();
    pollTimer = setInterval(refreshAll, 5000);
  }

  function stopLive() {
    if (sse) { sse.close(); sse = null; }
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  async function refreshAll() {
    const [st, ss] = await Promise.all([api('/api/status'), api('/api/sessions')]);
    if (st.status === 401 || ss.status === 401) {
      showLogin('Session expired. Please sign in again.');
      return;
    }
    if (st.ok) renderStatus(st.data);
    if (ss.ok) renderSessions(ss.data.sessions || []);
  }

  function renderStatus(d) {
    $('badge-mode').textContent = 'mode: ' + (d.mode || '-');
    $('badge-profile').textContent = 'profile: ' + (d.deception_profile || '-');
    const rt = d.runtime || {};
    $('badge-det').textContent = 'detection: ' + (rt.detection_mode || '-');

    const m = d.metrics || {};
    const lvls = m.detections_by_level || {};
    $('kpi-total').textContent = String(m.total_requests || 0);
    $('kpi-fast').textContent = 'Fast-path: ' + (m.fast_path_requests || 0);
    $('kpi-contained').textContent = String(m.contained_requests || 0);
    $('kpi-sessions').textContent = 'Active: ' + (rt.active_sessions || 0) + ' · Contained: ' + (rt.contained_sessions || 0);
    $('kpi-siem').textContent = String(m.siem_events_emitted || 0);
    $('kpi-dropped').textContent = 'Dropped: ' + (m.siem_events_dropped || 0);
    $('kpi-crithigh').textContent = (lvls.CRITICAL || 0) + ' / ' + (lvls.HIGH || 0);
    $('kpi-medlow').textContent = 'Med: ' + (lvls.MEDIUM || 0) + ' · Low: ' + (lvls.LOW || 0);

    // Sync controls only if user isn't actively editing them
    if (document.activeElement !== $('sel-profile') && d.deception_profile) {
      $('sel-profile').value = d.deception_profile;
    }
    if (document.activeElement !== $('sel-detmode') && rt.detection_mode) {
      $('sel-detmode').value = rt.detection_mode;
    }
    if (document.activeElement !== $('inp-threshold') && rt.contain_threshold) {
      $('inp-threshold').value = String(rt.contain_threshold);
    }

    const tw = d.shadow_twin || {};
    const tb = $('twin-badge');
    tb.textContent = tw.learned ? 'auto-learned' : 'default/config';
    tb.className = 'pill ' + (tw.learned ? 'pill-ok' : 'pill-muted');
    $('twin-title').textContent = tw.site_title || '-';
    $('twin-lang').textContent = (tw.lang || '-') + ' / ' + (tw.json_style || '-');
    $('twin-token').textContent = tw.token_prefix || '-';
    $('twin-cookie').textContent = tw.session_cookie || '-';
    $('twin-counts').textContent =
      'HTML: ' + (tw.html_shell_count || 0) +
      ' · API: ' + (tw.api_template_count || 0) +
      ' · CSS: ' + (tw.stylesheet_count || 0);
  }

  function renderSessions(list) {
    const tbody = $('sessions-body');
    tbody.replaceChildren();
    if (!list.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 8;
      td.className = 'muted center';
      td.textContent = 'No active client buckets';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const s of list) {
      const tr = document.createElement('tr');

      const addCell = (txt, cls) => {
        const td = document.createElement('td');
        if (cls) td.className = cls;
        td.textContent = txt;
        tr.appendChild(td);
      };

      addCell(s.client_ip || '-', 'mono');
      addCell(s.bucket || '-', 'mono');

      const tdActor = document.createElement('td');
      const pill = document.createElement('span');
      pill.textContent = s.actor_class || 'BENIGN';
      pill.className = 'pill ' + actorPillClass(s.actor_class);
      tdActor.appendChild(pill);
      tr.appendChild(tdActor);

      addCell((s.agentic_confidence || 0) + ' / ' + (s.offensive_score || 0), 'mono');
      addCell(s.session_state || 'NORMAL', s.contained ? 'lvl-CRITICAL' : 'muted');
      addCell((s.triggers || []).join(', ') || '-', 'mono');
      addCell((s.last_seen || '').replace('T', ' ').slice(0, 19), 'mono muted');

      const tdAct = document.createElement('td');
      const btn = document.createElement('button');
      btn.className = 'btn btn-sm btn-danger-ghost';
      btn.textContent = 'Release';
      btn.addEventListener('click', () => releaseBucket(s.session_key));
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }
  }

  function actorPillClass(ac) {
    if (ac === 'CONFIRMED_AGENTIC') return 'pill-crit';
    if (ac === 'SUSPECTED_AGENTIC') return 'pill-warn';
    if (ac === 'HUMAN_TOOL_OR_SCANNER') return 'pill-info';
    return 'pill-muted';
  }

  async function loadNotifications() {
    const res = await api('/api/notifications');
    if (!res.ok || !res.data.notifications) return;
    renderNotifications(res.data.notifications);
  }

  function renderNotifications(n) {
    $('notif-min-level').value = n.min_level || 'CRITICAL';
    $('notif-cooldown').value = String(n.cooldown_sec || 300);
    $('notif-noisy').checked = Boolean(n.include_noisy_deception);

    const tg = n.telegram || {};
    $('notif-tg-en').checked = Boolean(tg.enabled);
    $('notif-tg-chat').value = tg.chat_id || '';
    $('notif-tg-token').value = '';
    $('notif-tg-badge').textContent = tg.token_configured ? '(saved: ' + (tg.token_preview || '****') + ')' : '(not set)';

    const dc = n.discord || {};
    $('notif-dc-en').checked = Boolean(dc.enabled);
    $('notif-dc-url').value = '';
    $('notif-dc-badge').textContent = dc.url_configured ? '(saved: ' + (dc.url_preview || '****') + ')' : '(not set)';

    const sl = n.slack || {};
    $('notif-sl-en').checked = Boolean(sl.enabled);
    $('notif-sl-url').value = '';
    $('notif-sl-badge').textContent = sl.url_configured ? '(saved: ' + (sl.url_preview || '****') + ')' : '(not set)';

    const wh = n.webhook || {};
    $('notif-wh-en').checked = Boolean(wh.enabled);
    $('notif-wh-url').value = '';
    $('notif-wh-token').value = '';
    $('notif-wh-badge').textContent = wh.url_configured ? '(saved: ' + (wh.url_preview || '****') + ')' : '(not set)';
    $('notif-wh-tok-badge').textContent = wh.token_configured ? '(saved: ' + (wh.token_preview || '****') + ')' : '(none)';

    const st = n.stats || {};
    let statText = 'Sent: ' + (st.sent || 0) + ' · Suppressed: ' + (st.suppressed || 0) + ' · Failed: ' + (st.failed || 0);
    if (st.last_error) statText += ' · Last err: ' + st.last_error;
    $('notify-stats').textContent = statText;
  }

  async function testNotificationChannel(channel) {
    $('notif-status').textContent = 'Sending test (' + (channel || 'enabled') + ')...';
    const res = await api('/api/notifications/test', {
      method: 'POST',
      body: JSON.stringify({ channel: channel || 'all' }),
    });
    const list = (res.data && res.data.results) || [];
    if (!list.length) {
      $('notif-status').textContent = 'No enabled channels to test. Save settings first.';
      return;
    }
    const summary = list.map((r) => r.channel + ': ' + (r.ok ? 'OK' : 'ERR (' + (r.error || 'failed') + ')')).join(' · ');
    $('notif-status').textContent = summary;
    loadNotifications();
  }

  async function releaseBucket(target) {
    const res = await api('/api/sessions/release', {
      method: 'POST',
      body: JSON.stringify({ target }),
    });
    if (res.ok) {
      $('ctrl-status').textContent = 'Released ' + target;
      refreshAll();
    } else {
      $('ctrl-status').textContent = 'Release failed: ' + (res.data.error || res.status);
    }
  }

  async function loadRecentEvents() {
    const res = await api('/api/events/recent');
    if (!res.ok) return;
    allEvents.length = 0;
    for (const ev of (res.data.events || [])) {
      allEvents.push(ev);
    }
    renderFeed();
  }

  function startSSE() {
    if (sse) sse.close();
    sse = new EventSource('/api/events/stream');
    sse.onopen = () => {
      $('stream-indicator').textContent = 'SSE: live';
      $('stream-indicator').className = 'pill pill-ok';
    };
    sse.onerror = () => {
      $('stream-indicator').textContent = 'SSE: reconnecting';
      $('stream-indicator').className = 'pill pill-warn';
    };
    sse.onmessage = (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        allEvents.push(ev);
        if (allEvents.length > MAX_FEED) allEvents.shift();
        if (!paused) renderFeed();
      } catch (_) {}
    };
  }

  function renderFeed() {
    const lvlF = $('filter-level').value;
    const actF = $('filter-actor').value;
    const q = $('filter-search').value.trim().toLowerCase();
    const box = $('siem-feed');
    box.replaceChildren();

    const filtered = allEvents.filter((e) => {
      const a = e.anti_agentic || {};
      if (lvlF !== 'ALL' && a.level !== lvlF) return false;
      if (actF !== 'ALL' && a.actor_class !== actF) return false;
      if (q) {
        const hay = [
          e.source && e.source.ip,
          e.rule && e.rule.id,
          e.rule && e.rule.name,
          e.url && e.url.path,
          e.message,
          a.actor_class,
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    for (let i = filtered.length - 1; i >= 0; i--) {
      const e = filtered[i];
      const a = e.anti_agentic || {};
      const lvl = a.level || 'LOW';
      const div = document.createElement('div');
      div.className = 'feed-line lvl-' + lvl;
      const ts = (e['@timestamp'] || '').slice(0, 19).replace('T', ' ');
      const rid = (e.rule && e.rule.id) || '?';
      const ip = (e.source && e.source.ip) || '?';
      const method = (e.http && e.http.request && e.http.request.method) || '?';
      const path = (e.url && e.url.path) || '?';
      div.textContent =
        '[' + ts + '][' + lvl + '][' + rid + '] ' +
        (a.actor_class || '-') +
        ' ag=' + (a.agentic_confidence || 0) +
        ' off=' + (a.offensive_score || 0) +
        ' ip=' + ip + ' ' + method + ' ' + path + ' -> ' + (e.message || '');
      box.appendChild(div);
    }
  }

  $('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const tok = $('token-input').value.trim();
    const res = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ token: tok }),
    });
    if (!res.ok) {
      showLogin('Authentication failed: ' + (res.data.error || res.status));
      return;
    }
    csrfToken = res.data.csrf_token || '';
    $('token-input').value = '';
    showApp();
  });

  $('logout-btn').addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST', body: '{}' });
    csrfToken = '';
    showLogin('');
  });

  $('refresh-btn').addEventListener('click', refreshAll);

  $('config-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const payload = {
      deception_profile: $('sel-profile').value,
      detection_mode: $('sel-detmode').value,
      contain_threshold: parseInt($('inp-threshold').value, 10) || 70,
    };
    const res = await api('/api/config', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      $('ctrl-status').textContent = 'Applied live policy at ' + new Date().toLocaleTimeString();
      refreshAll();
    } else {
      $('ctrl-status').textContent = 'Failed: ' + (res.data.error || res.status);
    }
  });

  $('notify-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const payload = {
      min_level: $('notif-min-level').value,
      cooldown_sec: parseInt($('notif-cooldown').value, 10) || 300,
      include_noisy_deception: $('notif-noisy').checked,
      telegram: {
        enabled: $('notif-tg-en').checked,
        bot_token: $('notif-tg-token').value.trim(),
        chat_id: $('notif-tg-chat').value.trim(),
      },
      discord: {
        enabled: $('notif-dc-en').checked,
        webhook_url: $('notif-dc-url').value.trim(),
      },
      slack: {
        enabled: $('notif-sl-en').checked,
        webhook_url: $('notif-sl-url').value.trim(),
      },
      webhook: {
        enabled: $('notif-wh-en').checked,
        webhook_url: $('notif-wh-url').value.trim(),
        bearer_token: $('notif-wh-token').value.trim(),
      },
    };
    const res = await api('/api/notifications', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (res.ok && res.data.notifications) {
      renderNotifications(res.data.notifications);
      $('notif-status').textContent = 'Saved notification settings at ' + new Date().toLocaleTimeString();
    } else {
      $('notif-status').textContent = 'Save failed: ' + (res.data.error || res.status);
    }
  });

  $('notif-test-all').addEventListener('click', () => testNotificationChannel('all'));
  document.querySelectorAll('.notify-test-btn').forEach((btn) => {
    btn.addEventListener('click', () => testNotificationChannel(btn.dataset.channel));
  });

  $('pause-btn').addEventListener('click', () => {
    paused = !paused;
    $('pause-btn').textContent = paused ? 'Resume' : 'Pause';
    if (!paused) renderFeed();
  });
  $('filter-level').addEventListener('change', renderFeed);
  $('filter-actor').addEventListener('change', renderFeed);
  $('filter-search').addEventListener('input', renderFeed);

  // Initial session check
  api('/api/auth/me').then((res) => {
    if (res.ok && res.data.authenticated) {
      csrfToken = res.data.csrf_token || '';
      showApp();
    } else {
      showLogin('');
    }
  });
})();
