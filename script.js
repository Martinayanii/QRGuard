document.addEventListener('DOMContentLoaded', () => {
    // ── Anonymous User ID ────────────────────────
    function getAnonymousId() {
        let anonId = localStorage.getItem('qrguard_anon_id');
        if (!anonId) {
            anonId = 'anon_' + Math.random().toString(36).substr(2, 9) + Date.now().toString(36);
            localStorage.setItem('qrguard_anon_id', anonId);
        }
        return anonId;
    }
    const anonymousUserId = getAnonymousId();

    // == State sections ==
    const stateHome = document.getElementById('state-home');
    const stateCamera = document.getElementById('state-camera');
    const stateLoading = document.getElementById('state-loading');
    const stateResult = document.getElementById('state-result');

    // == Camera elements ==
    const video = document.getElementById('camera-video');
    const canvas = document.getElementById('camera-canvas');
    const scanViewport = document.querySelector('.scanner-viewport');
    const scanHint = document.getElementById('scan-hint');

    // == Upload elements ==
    const fileInput = document.getElementById('file-input');
    const uploadArea = document.getElementById('upload-area');

    // == Result elements ==
    const resultCard = document.getElementById('result-card');
    const statusIcon = document.getElementById('status-icon');
    const statusTitle = document.getElementById('status-title');
    const detectedUrl = document.getElementById('detected-url');
    const threatScore = document.getElementById('threat-score');
    const scoreFill = document.getElementById('score-fill');
    const reasonList = document.getElementById('reason-list');

    // == Buttons ==
    const btnGallery = document.getElementById('btn-gallery');
    const btnStartCamera = document.getElementById('btn-start-camera');
    const btnStopCamera = document.getElementById('btn-stop-camera');
    const btnReset = document.getElementById('btn-reset');

    let cameraStream = null;
    let scanLoopId = null;
    let isScanning = false;

    // ── State Machine ────────────────────────────
    function showState(section) {
        [stateHome, stateCamera, stateLoading, stateResult]
            .forEach(s => s.classList.add('hidden'));
        section.classList.remove('hidden');
    }

    // ── Drag & Drop ──────────────────────────────
    uploadArea.addEventListener('dragover', e => { e.preventDefault(); uploadArea.classList.add('dragover'); });
    uploadArea.addEventListener('dragleave', () => uploadArea.classList.remove('dragover'));
    uploadArea.addEventListener('drop', e => {
        e.preventDefault();
        uploadArea.classList.remove('dragover');
        if (e.dataTransfer.files.length > 0) handleUploadedFile(e.dataTransfer.files[0]);
    });

    // Gallery button
    btnGallery.addEventListener('click', e => { e.stopPropagation(); fileInput.click(); });
    fileInput.addEventListener('change', e => {
        if (e.target.files.length > 0) handleUploadedFile(e.target.files[0]);
    });

    // ── Camera ───────────────────────────────────
    btnStartCamera.addEventListener('click', e => { e.stopPropagation(); startCamera(); });
    btnStopCamera.addEventListener('click', stopCamera);

    async function startCamera() {
        // 1. Switch to camera state immediately — shows the scanner UI skeleton
        showState(stateCamera);
        isScanning = false;
        scanViewport.classList.remove('detected');
        scanHint.textContent = 'Membuka kamera...';

        // 2. Insert a loading overlay inside the scanner wrapper while getUserMedia runs
        const wrapper = document.querySelector('.scanner-wrapper');
        const initOverlay = document.createElement('div');
        initOverlay.className = 'camera-init-overlay';
        initOverlay.innerHTML = '<div class="spinner"></div><span>Membuka kamera...</span>';
        wrapper.appendChild(initOverlay);

        try {
            // 3. Request high-quality rear camera
            cameraStream = await navigator.mediaDevices.getUserMedia({
                video: {
                    facingMode: { ideal: 'environment' },
                    width: { min: 640, ideal: 1920 },
                    height: { min: 480, ideal: 1080 }
                },
                audio: false
            });

            video.srcObject = cameraStream;

            // 4. Remove overlay once video is ready to play
            video.addEventListener('canplay', () => {
                initOverlay.remove();
                scanHint.textContent = 'Arahkan kamera ke QR Code';
                isScanning = true;
                scanLoopId = requestAnimationFrame(scanFrame);
            }, { once: true });

            await video.play();

        } catch (err) {
            console.error('Camera error:', err.name, err.message);
            initOverlay.remove();

            let msg = 'Tidak dapat mengakses kamera.';
            if (err.name === 'NotAllowedError') msg = 'Izin kamera ditolak. Buka Pengaturan browser dan izinkan akses kamera untuk situs ini, lalu coba lagi.';
            else if (err.name === 'NotFoundError') msg = 'Tidak ditemukan kamera pada perangkat ini.';
            else if (err.name === 'NotReadableError') msg = 'Kamera sedang digunakan aplikasi lain. Tutup aplikasi lain lalu coba lagi.';
            else if (err.name === 'OverconstrainedError') msg = 'Kamera tidak mendukung resolusi yang diminta. Coba lagi.';

            alert(msg);
            showState(stateHome);
        }
    }

    function stopCamera() {
        isScanning = false;
        if (scanLoopId) { cancelAnimationFrame(scanLoopId); scanLoopId = null; }
        if (cameraStream) { cameraStream.getTracks().forEach(t => t.stop()); cameraStream = null; }
        video.srcObject = null;
        showState(stateHome);
    }

    function scanFrame() {
        if (!cameraStream || !isScanning) return;

        if (video.readyState === video.HAVE_ENOUGH_DATA) {
            // Match canvas to actual video dimensions for best detection quality
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            const ctx = canvas.getContext('2d', { willReadFrequently: true });
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

            const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = jsQR(imageData.data, imageData.width, imageData.height, {
                inversionAttempts: 'dontInvert'
            });

            if (code && code.data) {
                isScanning = false;
                scanViewport.classList.add('detected');
                scanHint.textContent = '✓ QR Code Terdeteksi!';
                setTimeout(() => {
                    stopCamera();
                    analyzeUrl(code.data);
                }, 600);
                return;
            }
        }

        scanLoopId = requestAnimationFrame(scanFrame);
    }

    // ── File Upload → /api/scan ───────────────────
    function handleUploadedFile(file) {
        if (!file.type.startsWith('image/')) { alert('Silakan unggah file gambar yang valid.'); return; }
        showState(stateLoading);
        const formData = new FormData();
        formData.append('file', file);
        formData.append('anonymous_user_id', anonymousUserId);
        fetch('/api/scan', { method: 'POST', body: formData })
            .then(r => r.json())
            .then(data => {
                if (data.error) { alert(`Error: ${data.error}`); fileInput.value = ''; showState(stateHome); }
                else displayResult(data);
            })
            .catch(() => { alert('Terjadi kesalahan. Pastikan server berjalan.'); fileInput.value = ''; showState(stateHome); });
    }

    // ── Analyze URL → /api/analyze ───────────────
    function analyzeUrl(url) {
        showState(stateLoading);
        fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url, anonymous_user_id: anonymousUserId })
        })
            .then(r => r.json())
            .then(data => {
                if (data.error) { alert(`Error: ${data.error}`); showState(stateHome); }
                else displayResult(data);
            })
            .catch(() => { alert('Terjadi kesalahan. Pastikan server berjalan.'); showState(stateHome); });
    }

    // ── Display Result ────────────────────────────
    btnReset.addEventListener('click', () => { fileInput.value = ''; showState(stateHome); });

    function displayResult(data) {
        resultCard.className = 'result-card';

        detectedUrl.textContent = data.url;
        detectedUrl.href = data.url.startsWith('http') ? data.url : `http://${data.url}`;
        detectedUrl.style.pointerEvents = 'auto';
        detectedUrl.style.color = '';
        detectedUrl.removeAttribute('title');

        // Animated score bar
        const target = Math.min(data.score, 100);
        let cur = 0;
        threatScore.textContent = 0;
        setTimeout(() => {
            scoreFill.style.width = `${target}%`;
            const iv = setInterval(() => {
                if (cur >= target) { clearInterval(iv); threatScore.textContent = data.score; }
                else { cur++; threatScore.textContent = cur; }
            }, 10);
        }, 100);

        // Status theme
        if (data.is_malicious) {
            resultCard.classList.add('status-danger');
            statusIcon.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i>';
            detectedUrl.style.pointerEvents = 'none';
            detectedUrl.style.color = 'var(--text-muted)';
            detectedUrl.title = 'Link dinonaktifkan demi keamanan';
        } else if (data.score > 0) {
            resultCard.classList.add('status-warning');
            statusIcon.innerHTML = '<i class="fa-solid fa-circle-exclamation"></i>';
        } else {
            resultCard.classList.add('status-safe');
            statusIcon.innerHTML = '<i class="fa-solid fa-shield-check"></i>';
        }
        statusTitle.textContent = data.severity;

        // Reasons list
        reasonList.innerHTML = '';
        const reasons = data.reasons.length > 0 ? data.reasons : ['Tidak ada indikator ancaman yang ditemukan.'];
        const isSafe = !data.is_malicious && data.score === 0;
        reasons.forEach(r => {
            const li = document.createElement('li');
            const ok = isSafe || r.startsWith('Tidak');
            li.className = ok ? 'safe-item' : 'danger-item';
            li.innerHTML = `<i class="fa-solid fa-${ok ? 'check' : 'xmark'}"></i><span>${r}</span>`;
            reasonList.appendChild(li);
        });

        showState(stateResult);
        if (typeof fetchLogs === 'function') {
            fetchLogs();
        }
    }

    // ── Scan History Scripting ────────────────────
    const btnRefreshLogs = document.getElementById('btn-refresh-logs');
    const logSearch = document.getElementById('log-search');
    const btnFilters = document.querySelectorAll('.btn-filter');
    const logList = document.getElementById('log-list');
    const logEmpty = document.getElementById('log-empty');
    const countAll = document.getElementById('count-all');
    const countSafe = document.getElementById('count-safe');
    const countWarning = document.getElementById('count-warning');
    const countDanger = document.getElementById('count-danger');

    let allLogs = [];
    let activeFilter = 'all';

    // Fetch Scan History Logs
    async function fetchLogs() {
        if (!btnRefreshLogs) return;
        const icon = btnRefreshLogs.querySelector('i');
        if (icon) icon.classList.add('fa-spin');

        try {
            const response = await fetch(`/api/logs?user_id=${anonymousUserId}`);
            if (response.ok) {
                allLogs = await response.json();
                updateFilterCounts();
                renderLogs();
            }
        } catch (err) {
            console.error('Error fetching logs:', err);
        } finally {
            if (icon) {
                setTimeout(() => icon.classList.remove('fa-spin'), 600);
            }
        }
    }

    // Update the counter badges next to filter tabs
    function updateFilterCounts() {
        if (!countAll) return;
        const total = allLogs.length;
        const safe = allLogs.filter(l => l.status === 'Aman').length;
        const warning = allLogs.filter(l => l.status === 'Mencurigakan').length;
        const danger = allLogs.filter(l => l.status === 'Berbahaya').length;

        countAll.textContent = total;
        countSafe.textContent = safe;
        countWarning.textContent = warning;
        countDanger.textContent = danger;
    }

    // Render filtered and searched logs to DOM
    function renderLogs() {
        if (!logList || !logEmpty) return;
        const query = logSearch ? logSearch.value.trim().toLowerCase() : '';

        // Filter by status and search query
        const filteredLogs = allLogs.filter(log => {
            const matchesStatus = (activeFilter === 'all') || (log.status === activeFilter);
            const matchesSearch = log.url.toLowerCase().includes(query) ||
                log.timestamp.includes(query) ||
                log.reasons.some(r => r.toLowerCase().includes(query));
            return matchesStatus && matchesSearch;
        });

        logList.innerHTML = '';

        const btnClearHistory = document.getElementById('btn-clear-history');

        if (filteredLogs.length === 0) {
            logEmpty.classList.remove('hidden');
            logList.classList.add('hidden');
            if (btnClearHistory && allLogs.length === 0) btnClearHistory.classList.add('hidden');
            return;
        }

        logEmpty.classList.add('hidden');
        logList.classList.remove('hidden');
        if (btnClearHistory) btnClearHistory.classList.remove('hidden');

        filteredLogs.forEach((log, index) => {
            const logItem = document.createElement('div');
            logItem.className = 'log-item';

            // Map severity to appropriate CSS class
            let badgeClass = 'badge-safe';
            if (log.status === 'Mencurigakan') {
                badgeClass = 'badge-warning';
            } else if (log.status === 'Berbahaya') {
                badgeClass = 'badge-danger';
            }

            const isSafe = log.status === 'Aman';
            let reasonClass = 'reason-ok';
            if (log.status === 'Mencurigakan') {
                reasonClass = 'reason-warn';
            } else if (log.status === 'Berbahaya') {
                reasonClass = 'reason-danger';
            }

            const reasonsHtml = log.reasons.length > 0
                ? log.reasons.map(r => `
                    <li class="${reasonClass}">
                        <i class="fa-solid fa-${isSafe ? 'check' : 'xmark'}"></i>
                        <span>${r}</span>
                    </li>
                  `).join('')
                : `
                    <li class="reason-ok">
                        <i class="fa-solid fa-check"></i>
                        <span>Tidak ada indikator ancaman yang ditemukan.</span>
                    </li>
                  `;

            // Build dynamic accordion card html
            logItem.innerHTML = `
                <div class="log-item-header">
                    <div class="log-item-info">
                        <div class="log-item-meta">
                            <span class="log-item-time">${log.timestamp}</span>
                            <span class="log-badge ${badgeClass}">${log.status}</span>
                        </div>
                        <div class="log-item-url" title="${log.url}">${log.url}</div>
                    </div>
                    <div class="log-item-controls">
                        <button class="btn-item-delete" data-timestamp="${log.timestamp}" title="Hapus item ini">
                            <i class="fa-solid fa-trash-can"></i>
                        </button>
                        <i class="fa-solid fa-chevron-down log-item-toggle"></i>
                    </div>
                </div>
                <div class="log-item-details">
                    <div class="log-details-content">
                        <div class="log-details-row">
                            <span class="log-details-label">URL Terdeteksi:</span>
                            <span class="log-details-value">
                                <a href="${isSafe ? (log.url.startsWith('http') ? log.url : 'http://' + log.url) : '#'}" 
                                   target="${isSafe ? '_blank' : '_self'}" 
                                   rel="noopener noreferrer"
                                   style="${isSafe ? '' : 'pointer-events: none; color: var(--text-muted);'}"
                                   title="${isSafe ? 'Buka tautan aman' : 'Tautan berbahaya dinonaktifkan'}">
                                   ${log.url}
                                </a>
                            </span>
                        </div>
                        <div class="log-details-row">
                            <span class="log-details-label">Threat Score / Jumlah Indikator:</span>
                            <span class="log-details-value">${log.score} indikator ancaman</span>
                        </div>
                        <div class="log-details-row">
                            <span class="log-details-label">Log Analisis Aturan (Rule-Based):</span>
                            <ul class="log-reasons-list">
                                ${reasonsHtml}
                            </ul>
                        </div>
                    </div>
                </div>
            `;

            // Setup accordion click trigger
            const header = logItem.querySelector('.log-item-header');
            header.addEventListener('click', () => {
                const wasExpanded = logItem.classList.contains('expanded');

                // Close all other open items for a neat accordion effect
                document.querySelectorAll('.log-item').forEach(item => {
                    item.classList.remove('expanded');
                });

                if (!wasExpanded) {
                    logItem.classList.add('expanded');
                }
            });

            const btnDelete = logItem.querySelector('.btn-item-delete');
            if (btnDelete) {
                btnDelete.addEventListener('click', (e) => {
                    e.stopPropagation();
                    if (typeof showModal === 'function') {
                        showModal('single', log.timestamp);
                    }
                });
            }

            logList.appendChild(logItem);
        });
    }

    // Set up filter click events
    btnFilters.forEach(btn => {
        btn.addEventListener('click', () => {
            btnFilters.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            activeFilter = btn.getAttribute('data-filter');
            renderLogs();
        });
    });

    // Set up search filter input
    if (logSearch) {
        logSearch.addEventListener('input', renderLogs);
    }

    // Set up refresh button
    if (btnRefreshLogs) {
        btnRefreshLogs.addEventListener('click', fetchLogs);
    }

    // Initial fetch on page load
    fetchLogs();

    // ── Theme Switcher Logic ─────────────────────
    const themeBtns = document.querySelectorAll('.theme-btn');

    function applyTheme(theme) {
        if (theme === 'dark' || (theme === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches)) {
            document.documentElement.setAttribute('data-theme', 'dark');
        } else {
            document.documentElement.removeAttribute('data-theme');
        }

        themeBtns.forEach(btn => {
            if (btn.getAttribute('data-theme-val') === theme) {
                btn.classList.add('active');
            } else {
                btn.classList.remove('active');
            }
        });
    }

    // Initialize UI state for theme
    const currentTheme = localStorage.getItem('qrguard_theme') || 'system';
    applyTheme(currentTheme);

    themeBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const selectedTheme = btn.getAttribute('data-theme-val');
            localStorage.setItem('qrguard_theme', selectedTheme);
            applyTheme(selectedTheme);
        });
    });

    // Listen for system theme changes if set to system
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
        if (localStorage.getItem('qrguard_theme') === 'system' || !localStorage.getItem('qrguard_theme')) {
            applyTheme('system');
        }
    });

    // ── Delete History Modal & Toast ─────────────────
    const btnClearHistory = document.getElementById('btn-clear-history');
    const confirmModal = document.getElementById('confirm-modal');
    const btnModalCancel = document.getElementById('btn-modal-cancel');
    const btnModalConfirm = document.getElementById('btn-modal-confirm');
    const modalTitle = document.getElementById('modal-title');
    const modalDesc = document.getElementById('modal-desc');
    let deleteTarget = null;

    window.showModal = function(type, target) {
        deleteTarget = target;
        if (type === 'all') {
            modalTitle.textContent = 'Hapus Semua Riwayat?';
            modalDesc.textContent = 'Semua riwayat pemindaian Anda akan dihapus permanen. Tindakan ini tidak dapat dibatalkan.';
        } else {
            modalTitle.textContent = 'Hapus Item Ini?';
            modalDesc.textContent = 'Data pemindaian ini akan dihapus secara permanen.';
        }
        confirmModal.classList.remove('hidden');
    };

    function hideModal() {
        confirmModal.classList.add('hidden');
        deleteTarget = null;
    }

    if (btnModalCancel) btnModalCancel.addEventListener('click', hideModal);

    if (btnModalConfirm) {
        btnModalConfirm.addEventListener('click', async () => {
            hideModal();
            const payload = { user_id: anonymousUserId };
            if (deleteTarget !== 'all') {
                payload.timestamp = deleteTarget;
            }

            try {
                const response = await fetch('/api/logs', {
                    method: 'DELETE',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                
                if (response.ok) {
                    showToast('Riwayat berhasil dihapus', 'success');
                    fetchLogs(); // Reload logs from server
                } else {
                    showToast('Gagal menghapus riwayat', 'error');
                }
            } catch (err) {
                showToast('Terjadi kesalahan koneksi', 'error');
            }
        });
    }

    if (btnClearHistory) {
        btnClearHistory.addEventListener('click', () => {
            window.showModal('all', 'all');
        });
    }

    function showToast(message, type = 'success') {
        const container = document.getElementById('toast-container');
        if (!container) return;
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.innerHTML = `<i class="fa-solid ${type === 'success' ? 'fa-circle-check' : 'fa-triangle-exclamation'}"></i><span>${message}</span>`;
        container.appendChild(toast);
        
        setTimeout(() => {
            toast.classList.add('fade-out');
            setTimeout(() => toast.remove(), 300);
        }, 3000);
    }
});
