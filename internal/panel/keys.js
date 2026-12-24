// app.js supplies the shared API client, HTML escaping and panel navigation.
let keyRows = [];
let keyLoadVersion = 0;
let editingKey = null;
let selectedModels = new Set();
let keyCatalog = new Map();
let editorVersion = 0;

async function loadKeys() {
  const version = ++keyLoadVersion;
  try {
    const data = await api('keys');
    if (version !== keyLoadVersion) return;
    keyRows = data.keys;
    $('newKey').disabled = false;
    renderKeys();
  } catch (err) {
    if (version !== keyLoadVersion) return;
    $('newKey').disabled = true;
    $('keyCount').textContent = '';
    $('keyRows').textContent = err.message;
  }
}

function renderKeys() {
  const query = $('findKey').value.trim().toLowerCase();
  const status = $('keyFilter').value;
  const rows = keyRows.filter(key => {
    if (status && key.enabled !== (status === 'on')) return false;
    return [key.name, key.note, key.suffix, ...key.models].join(' ').toLowerCase().includes(query);
  });
  $('keyCount').textContent = `显示 ${rows.length} / ${keyRows.length} 把`;
  if (!rows.length) {
    $('keyRows').innerHTML = keyRows.length
      ? '<p class="key-empty">没有匹配的密钥</p>'
      : '<p class="key-empty">为每个客户端创建独立密钥，并选择它可以使用的模型。</p>';
    return;
  }
  $('keyRows').innerHTML = rows.map(key => {
    const scope = key.all_models ? '全部开放模型' :
      `<details><summary>已分配 ${key.models.length} 个模型</summary>
      ${key.models.map(id => '<code>' + esc(id) + '</code>').join('')}</details>`;
    const last = key.calls ? new Date(key.last_used).toLocaleString('zh-CN') : '暂无请求';
    return `<article class="key-row" data-id="${esc(key.id)}">
      <div>
        <div class="key-title"><strong>${esc(key.name)}</strong>
          <span class="tag ${key.enabled ? 'ok' : ''}">${key.enabled ? '已启用' : '已停用'}</span>
        </div>
        <div class="key-meta"><code>sk-wb-••••${esc(key.suffix)}</code></div>
        ${key.note ? '<div class="key-meta">' + esc(key.note) + '</div>' : ''}
      </div>
      <div>${scope}<div class="key-meta">创建于 ${new Date(key.created_at).toLocaleDateString('zh-CN')}</div></div>
      <div>${key.calls} 次请求<div class="key-meta">${last}</div></div>
      <div class="key-actions">
        <button class="xs" data-op="edit">编辑权限</button>
        <button class="xs" data-op="toggle">${key.enabled ? '停用' : '启用'}</button>
        <button class="xs danger" data-op="remove">删除</button>
      </div>
    </article>`;
  }).join('');
}

function visibleModels() {
  const query = $('findModel').value.trim().toLowerCase();
  const realm = $('keyRealm').value;
  return Array.from(keyCatalog.keys()).filter(id =>
    (!realm || id.startsWith(realm + ':')) &&
    (id + ' ' + keyCatalog.get(id)).toLowerCase().includes(query)
  );
}

function renderModelsForKey() {
  const visible = visibleModels();
  $('pickedCount').textContent = `已选 ${selectedModels.size} 个 · 当前 ${visible.length} 个`;
  $('pickShown').disabled = !visible.length;
  $('pickNone').disabled = !selectedModels.size;
  $('keyModels').innerHTML = visible.map(id =>
    `<label class="key-option">
      <input type="checkbox" value="${esc(id)}" ${selectedModels.has(id) ? 'checked' : ''}>
      <code>${esc(id)}</code>
      <span>${esc(keyCatalog.get(id))}</span>
    </label>`
  ).join('') || '<p class="key-empty">暂无匹配的模型</p>';
}

async function openKeyEditor(key) {
  const version = ++editorVersion;
  editingKey = key;
  $('keyForm').reset();
  $('editorTitle').textContent = key ? '编辑密钥与模型权限' : '创建调用密钥';
  $('keyName').value = key?.name || '';
  $('keyNote').value = key?.note || '';
  $('keyEnabled').checked = key?.enabled ?? true;
  $('keyScope').value = key?.all_models ? 'all' : 'some';
  $('keySelection').hidden = !!key?.all_models;
  $('saveKey').textContent = key ? '保存修改' : '创建密钥';
  $('keyError').textContent = '';
  selectedModels = new Set(key?.models || []);
  keyCatalog = new Map([...selectedModels].map(id => [id, '已分配']));
  $('catalogNote').textContent = '正在读取模型目录…';
  renderModelsForKey();
  $('keyEditor').showModal();
  $('keyName').focus();
  try {
    const data = await api('models');
    if (version !== editorVersion) return;
    for (const model of data.models) {
      const label = model.name || '';
      keyCatalog.set(model.id, model.id === label || model.id.endsWith(':' + label) ? '' : label);
    }
    $('catalogNote').textContent = '调用时请使用完整模型 ID。全局隐藏规则优先。';
    renderModelsForKey();
  } catch (err) {
    if (version === editorVersion) $('catalogNote').textContent = '目录暂不可用，可手动添加模型 ID。';
  }
}

function addModelID() {
  const id = $('customModel').value.trim();
  if (!/^(global|cn):\S+$/.test(id)) {
    $('keyError').textContent = '请填写带 global: 或 cn: 前缀的完整模型 ID。';
    return false;
  }
  if (!keyCatalog.has(id)) keyCatalog.set(id, '手动添加');
  selectedModels.add(id);
  $('customModel').value = $('findModel').value = $('keyRealm').value = '';
  $('keyError').textContent = '';
  renderModelsForKey();
  return true;
}

function policyFor(key) {
  const { name, note, enabled, all_models, models, revision } = key;
  return { name, note, enabled, all_models, models, revision };
}

async function saveKey(event) {
  event.preventDefault();
  if ($('saveKey').disabled) return;
  const all = $('keyScope').value === 'all';
  if (!all && $('customModel').value.trim() && !addModelID()) return;
  if (!all && selectedModels.size === 0) {
    $('keyError').textContent = '请至少分配一个模型，或选择全部开放模型。';
    return;
  }
  const key = editingKey;
  const body = JSON.stringify({
    name: $('keyName').value.trim(), note: $('keyNote').value.trim(),
    enabled: $('keyEnabled').checked, all_models: all,
    models: all ? [] : [...selectedModels], revision: key?.revision
  });
  $('saveKey').disabled = $('cancelKey').disabled = true;
  try {
    const result = await api(key ? 'keys/' + key.id : 'keys', { method: key ? 'PUT' : 'POST', body });
    $('keyEditor').close();
    if (!key) {
      $('newSecret').value = result.token;
      $('copySecret').textContent = '复制密钥';
      $('keyReceipt').showModal();
    } else {
      toast('模型权限已更新', 'ok');
    }
    await loadKeys();
  } catch (err) {
    $('keyError').textContent = err.message;
  } finally {
    $('saveKey').disabled = $('cancelKey').disabled = false;
  }
}

async function handleKeyAction(event) {
  const button = event.target.closest('button[data-op]');
  if (!button) return;
  const key = keyRows.find(item => item.id === button.closest('article').dataset.id);
  if (!key) return;
  const op = button.dataset.op;
  if (op === 'edit') return openKeyEditor(key);
  const remove = op === 'remove';
  if (remove && !confirm('永久删除「' + key.name + '」？使用它的客户端将立即失去访问权限。')) return;
  const input = remove ? { revision: key.revision } : { ...policyFor(key), enabled: !key.enabled };
  button.disabled = true;
  try {
    await api('keys/' + key.id, { method: remove ? 'DELETE' : 'PUT', body: JSON.stringify(input) });
  } catch (err) {
    toast(err.message, 'err');
  } finally {
    await loadKeys();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  $('newKey').onclick = () => openKeyEditor(null);
  $('adminKeyConfig').onclick = () => document.querySelector('.nav a[data-view="config"]').click();
  $('findKey').oninput = $('keyFilter').onchange = renderKeys;
  $('keyRows').onclick = handleKeyAction;
  $('keyScope').onchange = () => { $('keySelection').hidden = $('keyScope').value === 'all'; };
  $('findModel').oninput = $('keyRealm').onchange = renderModelsForKey;
  $('keyModels').onchange = event => {
    const input = event.target;
    if (input.checked) selectedModels.add(input.value);
    else selectedModels.delete(input.value);
    $('pickedCount').textContent = `已选 ${selectedModels.size} 个 · 当前 ${visibleModels().length} 个`;
    $('pickNone').disabled = !selectedModels.size;
  };
  $('pickShown').onclick = () => {
    visibleModels().forEach(id => selectedModels.add(id));
    renderModelsForKey();
  };
  $('pickNone').onclick = () => { selectedModels.clear(); renderModelsForKey(); };
  $('addModel').onclick = addModelID;
  $('customModel').onkeydown = event => {
    if (event.key === 'Enter') { event.preventDefault(); addModelID(); }
  };
  $('findModel').onkeydown = event => { if (event.key === 'Enter') event.preventDefault(); };
  $('keyForm').onsubmit = saveKey;
  $('cancelKey').onclick = () => $('keyEditor').close();
  $('keyEditor').oncancel = event => { if ($('saveKey').disabled) event.preventDefault(); };
  $('closeReceipt').onclick = () => {
    $('newSecret').value = '';
    $('keyReceipt').close();
  };
  $('keyReceipt').onclose = () => { $('newSecret').value = ''; };
  $('copySecret').onclick = async () => {
    try {
      await navigator.clipboard.writeText($('newSecret').value);
      $('copySecret').textContent = '已复制';
    } catch {
      $('newSecret').select();
      $('copySecret').textContent = '请手动复制';
    }
  };
});
