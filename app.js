const API_BASE = '';

function showToast(message, type = 'success') {
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.className = `toast ${type}`;
    toast.classList.remove('hidden');
    setTimeout(() => {
        toast.classList.add('hidden');
    }, 3000);
}

function showModal(title, message, fullKey) {
    const modal = document.getElementById('modal');
    document.getElementById('modal-title').textContent = title;
    document.getElementById('modal-message').textContent = message;
    document.getElementById('modal-key-display').textContent = fullKey;
    modal.classList.remove('hidden');
}

function hideModal() {
    document.getElementById('modal').classList.add('hidden');
}

function formatDate(dateStr) {
    if (!dateStr) return '从未';
    const date = new Date(dateStr);
    return date.toLocaleString('zh-CN');
}

function formatDateShort(dateStr) {
    if (!dateStr) return '永不过期';
    const date = new Date(dateStr);
    const now = new Date();
    if (date < now) return '已过期';
    return date.toLocaleDateString('zh-CN');
}

async function apiRequest(path, options = {}) {
    try {
        const response = await fetch(API_BASE + path, {
            headers: { 'Content-Type': 'application/json' },
            ...options
        });
        const data = await response.json();
        return data;
    } catch (error) {
        console.error('API Error:', error);
        return null;
    }
}

async function loadKeys() {
    const keys = await apiRequest('/api/keys');
    if (!keys) return;
    
    const container = document.getElementById('keys-list');
    if (keys.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <div class="empty-state-icon">🔑</div>
                <p>暂无密钥，点击上方按钮创建第一个密钥</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = keys.map(key => {
        const statusClass = key.is_rotated ? 'status-rotated' : 'status-active';
        const statusText = key.is_rotated ? '已轮换' : '活跃';
        
        return `
            <div class="key-item">
                <div class="key-header">
                    <div>
                        <span class="key-name">${escapeHtml(key.name)}</span>
                        <span class="key-prefix">${escapeHtml(key.key_prefix)}...</span>
                        <span class="status-badge ${statusClass}">${statusText}</span>
                    </div>
                </div>
                ${key.description ? `<p style="color:#718096;font-size:13px;margin-bottom:12px;">${escapeHtml(key.description)}</p>` : ''}
                <div class="key-meta">
                    <span>📅 创建于: ${formatDate(key.created_at)}</span>
                    <span>⏰ 过期: ${formatDateShort(key.expires_at)}</span>
                    <span>📊 使用次数: ${key.use_count}</span>
                    <span>🕐 最后使用: ${formatDate(key.last_used_at)}</span>
                </div>
                ${key.scopes && key.scopes.length > 0 ? `
                    <div class="key-scopes">
                        ${key.scopes.map(s => `<span class="scope-tag">${escapeHtml(s)}</span>`).join('')}
                    </div>
                ` : ''}
                ${key.ip_whitelist && key.ip_whitelist.length > 0 ? `
                    <div class="key-ips">📍 IP白名单: ${key.ip_whitelist.join(', ')}</div>
                ` : ''}
                ${key.is_rotated && key.rotation_grace_until ? `
                    <div style="color:#dd6b20;font-size:12px;margin-bottom:12px;">
                        ⚠️ 轮换宽限期至: ${formatDate(key.rotation_grace_until)}
                    </div>
                ` : ''}
                <div class="key-actions">
                    ${!key.is_rotated ? `
                        <button class="btn-warning" onclick="rotateKey('${key.id}')">🔄 轮换</button>
                    ` : ''}
                    <button class="btn-danger" onclick="deleteKey('${key.id}')">🗑️ 删除</button>
                </div>
            </div>
        `;
    }).join('');
}

async function loadStats() {
    const stats = await apiRequest('/api/stats');
    if (!stats) return;
    
    const container = document.getElementById('stats-list');
    
    const totalKeys = stats.length;
    const totalUses = stats.reduce((sum, s) => sum + s.use_count, 0);
    const totalSuccess = stats.reduce((sum, s) => sum + s.success_count, 0);
    const totalFail = stats.reduce((sum, s) => sum + s.fail_count, 0);
    const overallRate = totalSuccess + totalFail > 0 
        ? Math.round((totalSuccess / (totalSuccess + totalFail)) * 100) 
        : 0;
    
    let statsHtml = `
        <div class="stat-grid">
            <div class="stat-card">
                <div class="stat-value">${totalKeys}</div>
                <div class="stat-label">密钥总数</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">${totalUses}</div>
                <div class="stat-label">总使用次数</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">${overallRate}%</div>
                <div class="stat-label">总体成功率</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">${totalFail}</div>
                <div class="stat-label">失败次数</div>
            </div>
        </div>
    `;
    
    if (stats.length === 0) {
        statsHtml += `
            <div class="empty-state">
                <div class="empty-state-icon">📊</div>
                <p>暂无统计数据</p>
            </div>
        `;
    } else {
        statsHtml += stats.map(stat => {
            let rateClass = '';
            if (stat.success_rate < 50) rateClass = 'low';
            else if (stat.success_rate < 80) rateClass = 'medium';
            
            return `
                <div class="stat-item">
                    <div class="stat-item-header">
                        <span class="stat-item-name">${escapeHtml(stat.name)} <span class="key-prefix">${escapeHtml(stat.key_prefix)}...</span></span>
                        <span class="stat-item-stats">
                            <span>使用: ${stat.use_count}</span>
                            <span>成功: ${stat.success_count}</span>
                            <span>失败: ${stat.fail_count}</span>
                            <span>成功率: ${stat.success_rate}%</span>
                        </span>
                    </div>
                    <p style="font-size:12px;color:#718096;">最后使用: ${formatDate(stat.last_used_at)}</p>
                    <div class="success-rate-bar">
                        <div class="success-rate-fill ${rateClass}" style="width: ${stat.success_rate}%"></div>
                    </div>
                </div>
            `;
        }).join('');
    }
    
    container.innerHTML = statsHtml;
}

async function loadLogs() {
    const keyId = document.getElementById('log-key-filter').value;
    const limit = document.getElementById('log-limit').value;
    
    let path = `/api/logs?limit=${limit}`;
    if (keyId) path += `&key_id=${keyId}`;
    
    const logs = await apiRequest(path);
    if (!logs) return;
    
    const container = document.getElementById('logs-list');
    if (logs.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <div class="empty-state-icon">📝</div>
                <p>暂无日志记录</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = logs.map(log => {
        const badgeClass = log.success ? 'success-badge' : 'fail-badge';
        const badgeText = log.success ? '成功' : '失败';
        
        let reasonText = '';
        if (log.reason === 'expired') reasonText = '密钥已过期';
        else if (log.reason === 'ip_not_allowed') reasonText = 'IP不在白名单';
        else if (log.reason === 'scope_mismatch') reasonText = 'Scope不匹配';
        else if (log.reason === 'key_not_found') reasonText = '密钥不存在';
        
        return `
            <div class="log-item">
                <div class="log-time">${formatDate(log.timestamp)}</div>
                <div class="log-details">
                    <span><span class="key-prefix">${escapeHtml(log.key_prefix)}...</span></span>
                    <span>📍 ${escapeHtml(log.ip)}</span>
                    <span><span class="${badgeClass}">${badgeText}</span></span>
                    ${reasonText ? `<span style="color:#e53e3e;">❌ ${reasonText}</span>` : ''}
                </div>
            </div>
        `;
    }).join('');
}

async function loadLogFilterOptions() {
    const keys = await apiRequest('/api/keys');
    if (!keys) return;
    
    const select = document.getElementById('log-key-filter');
    const currentValue = select.value;
    select.innerHTML = '<option value="">全部密钥</option>';
    
    keys.forEach(key => {
        const option = document.createElement('option');
        option.value = key.id;
        option.textContent = `${key.name} (${key.key_prefix}...)`;
        select.appendChild(option);
    });
    
    select.value = currentValue;
}

async function loadAlerts() {
    const alerts = await apiRequest('/api/alerts');
    if (!alerts) return;
    
    const container = document.getElementById('alerts-list');
    if (alerts.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <div class="empty-state-icon">✅</div>
                <p>暂无告警，一切正常</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = alerts.map(alert => `
        <div class="alert-item">
            <div class="alert-header">
                <span class="alert-type">🚨 ${escapeHtml(alert.type === 'multiple_ips' ? '多IP异常' : alert.type)}</span>
                <span style="font-size:12px;color:#a0aec0;">${formatDate(alert.timestamp)}</span>
            </div>
            <div class="alert-message">${escapeHtml(alert.message)}</div>
            <div class="alert-ips">涉及IP: ${alert.ips ? alert.ips.join(', ') : 'N/A'}</div>
        </div>
    `).join('');
}

async function createKey(event) {
    event.preventDefault();
    
    const name = document.getElementById('key-name').value.trim();
    const description = document.getElementById('key-description').value.trim();
    const scopesInput = document.getElementById('key-scopes').value.trim();
    const expiresInDays = parseInt(document.getElementById('key-expires').value) || 0;
    const ipsInput = document.getElementById('key-ips').value.trim();
    
    const scopes = scopesInput ? scopesInput.split(',').map(s => s.trim()).filter(s => s) : [];
    const ipWhitelist = ipsInput ? ipsInput.split(',').map(s => s.trim()).filter(s => s) : [];
    
    const data = await apiRequest('/api/keys', {
        method: 'POST',
        body: JSON.stringify({
            name,
            description,
            scopes,
            expires_in_days: expiresInDays,
            ip_whitelist: ipWhitelist
        })
    });
    
    if (data && data.full_key) {
        showModal('密钥已创建', `密钥 "${name}" 创建成功，请立即复制保存：`, data.full_key);
        document.getElementById('create-key-form').reset();
        document.getElementById('key-expires').value = '0';
        loadKeys();
        loadLogFilterOptions();
    } else {
        showToast('创建失败', 'error');
    }
}

async function deleteKey(keyId) {
    if (!confirm('确定要删除此密钥吗？此操作不可撤销。')) return;
    
    await apiRequest(`/api/keys/${keyId}`, { method: 'DELETE' });
    showToast('密钥已删除');
    loadKeys();
    loadStats();
    loadLogFilterOptions();
}

async function rotateKey(keyId) {
    if (!confirm('确定要轮换此密钥吗？旧密钥将有24小时宽限期。')) return;
    
    const data = await apiRequest(`/api/keys/${keyId}/rotate`, { method: 'PUT' });
    
    if (data && data.full_key) {
        showModal('密钥已轮换', '新密钥已生成，请立即复制保存：', data.full_key);
        loadKeys();
        loadStats();
        loadLogFilterOptions();
    } else {
        showToast('轮换失败', 'error');
    }
}

async function verifyKey(event) {
    event.preventDefault();
    
    const apiKey = document.getElementById('verify-key').value.trim();
    const scope = document.getElementById('verify-scope').value.trim();
    
    if (!apiKey) {
        showToast('请输入密钥', 'error');
        return;
    }
    
    const data = await apiRequest('/v1/auth/verify', {
        method: 'POST',
        body: JSON.stringify({
            api_key: apiKey,
            scope: scope || null
        })
    });
    
    const resultDiv = document.getElementById('verify-result');
    resultDiv.classList.add('show');
    
    if (data && data.valid) {
        resultDiv.className = 'verify-result show success';
        let html = '<h3>✅ 验证成功</h3>';
        html += `<p><strong>密钥名称:</strong> ${escapeHtml(data.name)}</p>`;
        html += `<p><strong>密钥ID:</strong> ${escapeHtml(data.key_id)}</p>`;
        if (data.scopes && data.scopes.length > 0) {
            html += `<p><strong>Scopes:</strong> ${data.scopes.join(', ')}</p>`;
        }
        if (data.is_rotated) {
            html += `<p style="color:#dd6b20;"><strong>⚠️ 注意:</strong> 此密钥已轮换，宽限期至 ${formatDate(data.grace_until)}</p>`;
        }
        resultDiv.innerHTML = html;
    } else {
        resultDiv.className = 'verify-result show error';
        resultDiv.innerHTML = `<h3>❌ 验证失败</h3><p>${data ? data.message : '请求失败'}</p>`;
    }
    
    loadLogs();
    loadStats();
    loadAlerts();
}

function copyKey() {
    const keyText = document.getElementById('modal-key-display').textContent;
    navigator.clipboard.writeText(keyText).then(() => {
        showToast('密钥已复制到剪贴板');
    }).catch(() => {
        showToast('复制失败，请手动复制', 'error');
    });
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function initTabs() {
    document.querySelectorAll('.nav-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const tab = btn.dataset.tab;
            
            document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            
            btn.classList.add('active');
            document.getElementById(`tab-${tab}`).classList.add('active');
            
            if (tab === 'keys') loadKeys();
            else if (tab === 'stats') loadStats();
            else if (tab === 'logs') {
                loadLogFilterOptions();
                loadLogs();
            }
            else if (tab === 'alerts') loadAlerts();
        });
    });
}

function initModal() {
    document.querySelectorAll('.modal-close, .modal-close-btn').forEach(btn => {
        btn.addEventListener('click', hideModal);
    });
    
    document.getElementById('modal').addEventListener('click', (e) => {
        if (e.target.id === 'modal') hideModal();
    });
    
    document.getElementById('copy-key-btn').addEventListener('click', copyKey);
}

document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initModal();
    
    document.getElementById('create-key-form').addEventListener('submit', createKey);
    document.getElementById('verify-form').addEventListener('submit', verifyKey);
    document.getElementById('refresh-logs').addEventListener('click', loadLogs);
    document.getElementById('log-key-filter').addEventListener('change', loadLogs);
    document.getElementById('log-limit').addEventListener('change', loadLogs);
    
    loadKeys();
    loadLogFilterOptions();
    
    setInterval(() => {
        const activeTab = document.querySelector('.nav-btn.active').dataset.tab;
        if (activeTab === 'logs') loadLogs();
        else if (activeTab === 'alerts') loadAlerts();
        else if (activeTab === 'stats') loadStats();
    }, 30000);
});
