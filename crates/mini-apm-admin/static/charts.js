(function () {
    'use strict';

    const cs = window.CleoSpark;
    if (!cs) return;

    function cssVar(name, fallback) {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
    }

    function currentTheme() {
        const attr = document.documentElement.getAttribute('data-theme');
        if (attr === 'light' || attr === 'dark') return attr;
        if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
            return 'light';
        }
        return 'dark';
    }

    function observeTheme(cb) {
        const observer = new MutationObserver(() => cb());
        observer.observe(document.documentElement, {
            attributes: true,
            attributeFilter: ['data-theme']
        });
        return observer;
    }

    function shortHour(raw) {
        const str = String(raw || '');
        const parts = str.split(' ');
        return parts.length > 1 ? parts[1] : str;
    }

    function formatCompact(v) {
        const n = Number(v || 0);
        if (Math.abs(n) >= 1_000_000) return (n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1) + 'M';
        if (Math.abs(n) >= 1_000) return (n / 1_000).toFixed(n >= 10_000 ? 0 : 1) + 'k';
        return String(Math.round(n));
    }

    function formatInt(v) {
        return Math.round(Number(v || 0)).toLocaleString('en-US');
    }

    function formatMsValue(v) {
        const n = Number(v);
        if (!Number.isFinite(n)) return '0 ms';
        return n >= 10 || n === 0 ? Math.round(n) + ' ms' : n.toFixed(1) + ' ms';
    }

    // Integer-only rounded ticks (never duplicates 0, 0, 1, 1, 1 on small counts).
    function niceIntTicks(maxVal) {
        const raw = Math.max(Number(maxVal) || 0, 0);
        if (raw <= 1) return { min: 0, max: 1, ticks: [0, 1] };
        if (raw <= 4) {
            const top = Math.ceil(raw);
            const ticks = [];
            for (let i = 0; i <= top; i++) ticks.push(i);
            return { min: 0, max: top, ticks };
        }
        const rawStep = raw / 4;
        const mag = Math.pow(10, Math.floor(Math.log10(rawStep)));
        const norm = rawStep / mag;
        let mult = 10;
        if (norm <= 1) mult = 1;
        else if (norm <= 2) mult = 2;
        else if (norm <= 2.5) mult = 2.5;
        else if (norm <= 5) mult = 5;
        const step = Math.max(1, Math.ceil(mult * mag));
        const top = Math.ceil(raw / step) * step;
        const ticks = [];
        for (let v = 0; v <= top; v += step) ticks.push(v);
        return { min: 0, max: top, ticks };
    }

    function niceMsTicks(maxVal) {
        const raw = Math.max(Number(maxVal) || 0, 4);
        const rawStep = raw / 4;
        const mag = Math.pow(10, Math.floor(Math.log10(rawStep)));
        const norm = rawStep / mag;
        let mult = 10;
        if (norm <= 1) mult = 1;
        else if (norm <= 2) mult = 2;
        else if (norm <= 2.5) mult = 2.5;
        else if (norm <= 5) mult = 5;
        const step = mult * mag;
        const top = Math.ceil(raw / step) * step;
        const ticks = [];
        for (let v = 0; v <= top + step * 0.001; v += step) {
            ticks.push(Math.round(v * 100) / 100);
        }
        return { min: 0, max: top, ticks };
    }

    function tipNode(headerText, badgeText, rows) {
        const wrap = document.createElement('div');
        const head = document.createElement('div');
        head.className = 'cs-tip-head';
        head.textContent = headerText;
        if (badgeText) {
            const badge = document.createElement('span');
            badge.className = 'cs-tip-badge';
            badge.textContent = badgeText;
            head.appendChild(badge);
        }
        wrap.appendChild(head);

        rows.forEach((r) => {
            const line = document.createElement('div');
            line.className = 'cs-tip-row';

            const left = document.createElement('span');
            left.className = 'cs-tip-label';
            const dot = document.createElement('span');
            dot.className = 'cs-tip-dot';
            dot.style.backgroundColor = r.color;
            left.appendChild(dot);
            left.appendChild(document.createTextNode(r.label));

            const val = document.createElement('strong');
            val.textContent = r.value;

            line.appendChild(left);
            line.appendChild(val);
            wrap.appendChild(line);
        });
        return wrap;
    }

    // -------------------------------------------------------------------------
    // 1. Dashboard: synced Traffic (24h) bar chart + Avg Latency (24h) area
    // -------------------------------------------------------------------------
    let dashLast = null;
    let dashSync = null;
    let trafficEl = null;
    let latencyEl = null;
    let trafficHandle = null;
    let latencyHandle = null;
    let dashThemeBound = false;

    function buildDeployAnnotations(hours, deployHours, accentColor) {
        if (!Array.isArray(deployHours) || deployHours.length === 0) return [];
        const hourSet = new Set(hours);
        return deployHours
            .filter((h) => hourSet.has(h))
            .map((h) => ({
                kind: 'vertical',
                x: h,
                label: 'Deploy',
                color: accentColor,
                style: 'dashed'
            }));
    }

    function renderDashboard(data, deployHours) {
        const tEl = document.getElementById('trafficChart');
        const lEl = document.getElementById('latencyChart');
        if (!tEl || !lEl || !Array.isArray(data) || data.length === 0) return;

        if (!dashSync) {
            dashSync = cs.createSyncGroup({ syncTooltips: true, syncZoom: false });
        }

        const theme = currentTheme();
        const primaryColor = cssVar('--primary', '#5b93d4');
        const warningColor = cssVar('--warning', '#e67e22');
        const dangerColor = cssVar('--danger', '#e74c3c');
        const accentColor = cssVar('--accent', '#e67e22');

        const hours = data.map((d) => String(d.hour || ''));
        const counts = data.map((d) => Number(d.count || 0));
        const errors = data.map((d) => Number(d.error_count || 0));
        const latencies = data.map((d) => Number(d.avg_ms || 0));

        const deploySet = new Set(Array.isArray(deployHours) ? deployHours : []);
        const annotations = buildDeployAnnotations(hours, deployHours, accentColor);

        const reqSpec = niceIntTicks(Math.max(0, ...counts));
        const latSpec = niceMsTicks(Math.max(0, ...latencies));
        const sharedPadding = { top: 14, right: 20, bottom: 24, left: 48 };

        const trafficSpec = {
            id: 'miniapm-traffic',
            ariaLabel: 'Traffic over the last 24 hours',
            kind: 'bar',
            theme,
            height: 170,
            padding: sharedPadding,
            hoverMode: 'slice',
            sync: dashSync,
            data: {
                x: hours,
                series: [{ id: 'requests', label: 'Requests', y: counts, color: primaryColor }]
            },
            xAxis: { scale: 'band', format: shortHour },
            yAxis: { min: reqSpec.min, max: reqSpec.max, ticks: reqSpec.ticks, grid: true, format: formatCompact },
            annotations,
            tooltip: (ctx) => {
                const idx = ctx.pointIndex;
                const hour = hours[idx] || String(ctx.x || '');
                const req = counts[idx] || 0;
                const err = errors[idx] || 0;
                const rows = [{ color: primaryColor, label: 'Requests', value: formatInt(req) }];
                if (err > 0) {
                    rows.push({ color: dangerColor, label: 'Errors', value: formatInt(err) });
                }
                return tipNode(hour, deploySet.has(hour) ? 'Deploy' : null, rows);
            }
        };

        const latencySpec = {
            id: 'miniapm-latency',
            ariaLabel: 'Average response latency over the last 24 hours',
            kind: 'area',
            theme,
            height: 170,
            padding: sharedPadding,
            hoverMode: 'slice',
            showPoints: 'never',
            sync: dashSync,
            data: {
                x: hours,
                series: [{
                    id: 'latency',
                    label: 'Avg Latency',
                    y: latencies,
                    color: warningColor,
                    fillOpacity: 0.14,
                    strokeWidth: 2
                }]
            },
            xAxis: { scale: 'band', format: shortHour },
            yAxis: {
                min: latSpec.min,
                max: latSpec.max,
                ticks: latSpec.ticks,
                grid: true,
                format: (v) => v + 'ms'
            },
            annotations,
            tooltip: (ctx) => {
                const idx = ctx.pointIndex;
                const hour = hours[idx] || String(ctx.x || '');
                const val = latencies[idx] || 0;
                return tipNode(hour, deploySet.has(hour) ? 'Deploy' : null, [
                    { color: warningColor, label: 'Avg Latency', value: formatMsValue(val) }
                ]);
            }
        };

        if (trafficHandle && trafficEl === tEl) {
            trafficHandle.update(trafficSpec);
        } else {
            if (trafficHandle) trafficHandle.destroy();
            trafficEl = tEl;
            trafficHandle = cs.mountChart(tEl, trafficSpec);
        }

        if (latencyHandle && latencyEl === lEl) {
            latencyHandle.update(latencySpec);
        } else {
            if (latencyHandle) latencyHandle.destroy();
            latencyEl = lEl;
            latencyHandle = cs.mountChart(lEl, latencySpec);
        }
    }

    window.drawDashboardCharts = function (data, deployHours) {
        dashLast = [data, deployHours];
        renderDashboard(data, deployHours);
        if (!dashThemeBound) {
            dashThemeBound = true;
            observeTheme(() => {
                if (dashLast) renderDashboard(dashLast[0], dashLast[1]);
            });
        }
    };

    // -------------------------------------------------------------------------
    // 2. Errors index: Dash0-style vertical red bar chart (integer Y ticks)
    // -------------------------------------------------------------------------
    window.mountErrorTrendChart = function (elId, data) {
        const el = document.getElementById(elId);
        if (!el || !Array.isArray(data) || data.length === 0) return;

        const hours = data.map((d) => String(d.hour || ''));
        const counts = data.map((d) => Number(d.count || 0));
        const ySpec = niceIntTicks(Math.max(0, ...counts));
        let handle = null;

        function buildSpec() {
            const dangerColor = cssVar('--danger', '#e74c3c');
            return {
                id: 'miniapm-errors-24h',
                ariaLabel: 'Error occurrences over the last 24 hours',
                kind: 'bar',
                theme: currentTheme(),
                height: 155,
                padding: { top: 12, right: 20, bottom: 24, left: 40 },
                hoverMode: 'slice',
                data: {
                    x: hours,
                    series: [{ id: 'errors', label: 'Errors', y: counts, color: dangerColor }]
                },
                xAxis: { scale: 'band', format: shortHour },
                yAxis: { min: ySpec.min, max: ySpec.max, ticks: ySpec.ticks, grid: true, format: formatCompact },
                tooltip: (ctx) => {
                    const idx = ctx.pointIndex;
                    const hour = hours[idx] || String(ctx.x || '');
                    const count = counts[idx] || 0;
                    const label = count === 1 ? '1 error' : formatInt(count) + ' errors';
                    return tipNode(hour, null, [{ color: dangerColor, label: 'Occurrences', value: label }]);
                }
            };
        }

        handle = cs.mountChart(el, buildSpec());
        observeTheme(() => {
            if (handle) handle.update(buildSpec());
        });
    };

    // -------------------------------------------------------------------------
    // 3. Error details: interactive 24h CleoSpark SVG sparkline + zero-CLS readout
    // -------------------------------------------------------------------------
    window.mountErrorSparkline = function (elId, readoutId, values) {
        const el = document.getElementById(elId);
        const readout = readoutId ? document.getElementById(readoutId) : null;
        if (!el || !Array.isArray(values) || values.length === 0) return;

        const nums = values.map((v) => Number(v || 0));
        let handle = null;

        function buildOpts() {
            return {
                values: nums,
                width: 108,
                height: 24,
                stroke: cssVar('--danger', '#e74c3c'),
                comparisonStroke: cssVar('--text-muted', '#8896a8'),
                strokeWidth: 1.5,
                crosshair: true,
                ariaLabel: '24 hour error occurrence trend',
                onHover: (pt) => {
                    if (!readout) return;
                    if (!pt || pt.value === null) {
                        readout.textContent = '';
                        return;
                    }
                    const hoursAgo = nums.length - 1 - pt.index;
                    const when = hoursAgo === 0 ? 'now' : hoursAgo + 'h ago';
                    readout.textContent = when + ': ' + formatInt(pt.value);
                }
            };
        }

        handle = cs.mountSparkline(el, buildOpts());
        observeTheme(() => {
            if (handle) handle.update(buildOpts());
        });
    };

    // -------------------------------------------------------------------------
    // 4. Trace details: CleoSpark renderTraceWaterfall + Dash0 ruler + span link
    // -------------------------------------------------------------------------
    function spanCategoryColor(category, isErr) {
        if (isErr) return cssVar('--danger', '#e74c3c');
        switch (category) {
            case 'http_server': return cssVar('--primary', '#5b93d4');
            case 'http_client': return '#3498db';
            case 'db': return cssVar('--success', '#27ae60');
            case 'search': return '#f39c12';
            case 'view': return '#1abc9c';
            case 'job': return '#9b59b6';
            case 'command':
            case 'rake': return cssVar('--accent', '#e67e22');
            default: return cssVar('--text-muted', '#8896a8');
        }
    }

    function formatRulerTick(ms) {
        if (ms <= 0) return '0ms';
        if (ms >= 100) return Math.round(ms) + 'ms';
        if (ms >= 10) return ms.toFixed(1) + 'ms';
        return ms.toFixed(2) + 'ms';
    }

    function expandSpanDetail(spanId) {
        const target = document.querySelector('.span-item[data-span-id="' + CSS.escape(spanId) + '"]');
        if (!target) return;
        const details = target.querySelector('.span-details');
        const toggle = target.querySelector('.span-toggle');
        if (details && details.style.display === 'none') {
            details.style.display = 'block';
            if (toggle) toggle.textContent = '−';
            target.classList.add('span-expanded');
        }
        target.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        target.classList.add('span-highlight');
        setTimeout(() => target.classList.remove('span-highlight'), 1400);
    }

    window.mountTraceWaterfall = function (elId, spans, totalMs) {
        const el = document.getElementById(elId);
        if (!el || !Array.isArray(spans) || spans.length === 0 || typeof cs.renderTraceWaterfall !== 'function') {
            return;
        }

        function render() {
            const byId = new Map();
            const csSpans = spans.map((s) => {
                const cat = String(s.category || 'internal').toLowerCase();
                const isErr = Number(s.status_code) === 2 || (s.http_status_code != null && Number(s.http_status_code) >= 500);
                const prefix = s.http_method
                    ? s.http_method + ' '
                    : s.db_operation
                        ? s.db_operation + ' '
                        : '';
                const label = prefix && !String(s.name || '').startsWith(prefix)
                    ? prefix + String(s.name || '')
                    : String(s.name || '');
                const metaParts = [cat.toUpperCase(), formatRulerTick(Number(s.duration_ms || 0))];
                if (s.offset_ms != null) metaParts.push('+' + formatRulerTick(Number(s.offset_ms || 0)));
                if (s.http_status_code != null) metaParts.push('HTTP ' + s.http_status_code);
                if (s.db_statement) metaParts.push(String(s.db_statement).slice(0, 140));
                byId.set(String(s.span_id), { cat, isErr, label });
                return {
                    id: String(s.span_id),
                    parentId: s.parent_span_id ? String(s.parent_span_id) : null,
                    label,
                    kind: cat,
                    startMs: Number(s.offset_ms || 0),
                    durationMs: Number(s.duration_ms || 0),
                    color: spanCategoryColor(cat, isErr),
                    status: isErr ? (s.http_status_code || 'error') : s.http_status_code,
                    meta: metaParts.join(' · ')
                };
            });

            const total = Number(totalMs) > 0 ? Number(totalMs) : undefined;
            el.innerHTML = cs.renderTraceWaterfall(csSpans, {
                totalMs: total,
                minBarPct: 0.5,
                ariaLabel: 'Trace waterfall timeline',
                className: 'miniapm-trace-waterfall'
            });

            // Upgrade time ruler header to intermediate ticks (0%, 25%, 50%, 75%, 100%)
            const headerTrack = el.querySelector('.cs-trace-header > span:nth-child(2)');
            if (headerTrack && total) {
                headerTrack.replaceChildren();
                headerTrack.className = 'cs-trace-ruler';
                [0, 0.25, 0.5, 0.75, 1].forEach((f) => {
                    const tick = document.createElement('span');
                    const val = total * f;
                    tick.textContent = f === 1 && total < 100 ? total.toFixed(2) + 'ms' : formatRulerTick(val);
                    headerTrack.appendChild(tick);
                });
            }

            // Prepend MiniAPM's crisp category pill inside each span label + bind click-to-detail
            el.querySelectorAll('.cs-trace-row').forEach((row) => {
                const sid = row.getAttribute('data-span-id') || '';
                const info = byId.get(sid);
                const labelEl = row.querySelector('.cs-trace-label');
                if (info && labelEl) {
                    const badge = document.createElement('span');
                    badge.className = 'span-category span-' + info.cat;
                    badge.textContent = info.cat;
                    const text = document.createElement('span');
                    text.className = 'cs-trace-label-text';
                    text.textContent = info.label;
                    labelEl.replaceChildren(badge, text);
                }
                row.addEventListener('click', () => expandSpanDetail(sid));
            });
        }

        render();
        observeTheme(render);
    };
})();
