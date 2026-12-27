'use strict'

const byId = id => document.getElementById(id)
const statuses = { active: 'В работе', maintenance: 'На обслуживании', retired: 'Списано' }
const dateFormat = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeStyle: 'medium' })
const formatDate = value => dateFormat.format(new Date(value))
const normalize = value => value.normalize('NFC').toLocaleLowerCase('ru')
let snapshot = null
let visible = []
let selected = null
let checkedBackup = null
let busy = false
let stopped = false

function element(tag, text, className) {
  const node = document.createElement(tag)
  if (text != null) node.textContent = text
  if (className) node.className = className
  return node
}

function showNotice(id, text) {
  const notice = byId(id)
  notice.textContent = text
  notice.hidden = !text
}

function setBusy(value) {
  busy = value
  for (const button of document.querySelectorAll('button')) {
    button.disabled = busy || stopped
  }
  if (stopped) return
  byId('backupFile').disabled = busy
  byId('backup').disabled = busy || !snapshot
  byId('downloadBackup').disabled = busy || !snapshot?.devices.length
  byId('restore').disabled = busy || !checkedBackup || !emptyRegistry()
  byId('add').disabled = byId('local').disabled = busy || stopped || !snapshot
  byId('csv').disabled = busy || stopped || visible.length === 0
  for (const input of document.querySelectorAll('#form input, #form select, #form textarea')) {
    input.readOnly = busy
    if (input.tagName === 'SELECT') input.disabled = busy
  }
}

function deviceRow(device) {
  const row = element('article', null, 'row')
  row.dataset.id = device.id
  const label = device.name + ', ' + device.site
  row.setAttribute('aria-label', label)
  const identity = element('div')
  identity.append(element('strong', device.name))
  if (device.isLocal) identity.append(element('small', 'Локальная инвентаризация'))
  const status = element('div')
  status.append(element('span', statuses[device.status], 'pill ' + device.status))
  const actions = element('div', null, 'actions')
  const edit = element('button', 'Изменить')
  edit.dataset.action = 'edit'
  edit.setAttribute('aria-label', 'Изменить устройство ' + label)
  edit.onclick = () => openEditor(device)
  actions.append(edit)
  if (device.isLocal) {
    const update = element('button', 'Обновить снимок')
    update.dataset.action = 'update'
    update.onclick = () => openConsent(device)
    actions.append(update)
  }
  row.append(identity, element('span', device.site, 'site'), status,
    element('time', formatDate(device.updatedAt)), actions)
  if (device.notes || device.inventory) {
    const details = element('details')
    details.append(element('summary', device.inventory ? 'Характеристики и заметки' : 'Заметки'))
    if (device.inventory) {
      const { os, architecture, processors, memoryMb } = device.inventory
      details.append(element('p', [os, architecture, 'Процессоров: ' + processors,
        'Лимит памяти .NET: ' + memoryMb + ' МиБ'].join(' · ')))
      if (device.collectedAt) details.append(element('small', 'Снимок от ' + formatDate(device.collectedAt)))
    }
    if (device.notes) details.append(element('p', device.notes))
    row.append(details)
  }
  return row
}

function renderDevices() {
  if (!snapshot) return
  const query = normalize(byId('search').value.trim())
  const status = byId('status').value
  const sort = byId('sort').value
  visible = snapshot.devices.filter(device =>
    (!status || status === device.status) &&
    [device.name, device.site, device.notes].some(value => normalize(value || '').includes(query)))
  visible.sort((a, b) => {
    if (sort === 'name' || sort === 'site') {
      return a[sort].localeCompare(b[sort], 'ru', { numeric: true })
    }
    const delta = Date.parse(a.updatedAt) - Date.parse(b.updatedAt)
    return sort === 'oldest' ? delta : -delta
  })
  for (const button of document.querySelectorAll('[data-status]')) {
    button.setAttribute('aria-pressed', String(button.dataset.status === status))
  }
  byId('count').textContent = 'Показано ' + visible.length + ' из ' + snapshot.devices.length
  byId('columns').hidden = !visible.length
  byId('empty').hidden = snapshot.devices.length !== 0
  byId('missing').hidden = !snapshot.devices.length || !!visible.length
  const list = document.createDocumentFragment()
  for (const device of visible) list.append(deviceRow(device))
  byId('devices').replaceChildren(list)
  byId('local').parentElement.hidden = !snapshot.devices.length
  byId('local').hidden = snapshot.devices.some(device => device.isLocal)
  setBusy(busy)
}

function render(data) {
  snapshot = data
  for (const button of document.querySelectorAll('[data-status]')) {
    const status = button.dataset.status
    button.querySelector('b').textContent = status
      ? data.devices.filter(device => device.status === status).length
      : data.devices.length
  }
  renderDevices()
  const events = [...data.events].sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
  byId('totalEvents').textContent = '(' + events.length + ')'
  byId('events').replaceChildren()
  if (!events.length) byId('events').append(element('p', 'Изменений пока нет.', 'muted'))
  for (const event of events) {
    const row = element('div', null, 'event')
    row.dataset.id = event.deviceId
    row.append(element('strong', event.name), element('span', event.action), element('time', formatDate(event.at)))
    byId('events').append(row)
  }
}

async function load(path, body, dialog, feedback) {
  if (busy || stopped) return
  setBusy(true)
  byId('error').hidden = true
  showNotice('feedback', '')
  if (dialog) showNotice(dialog.id + 'Error', '')
  let focusAfterSave
  try {
    const data = body ? await request(path, body) : await request(path)
    const existing = path === '/api/local' && data.registeredNow === false
    if (existing || path === '/api/restore') clearFilters()
    if (existing) feedback = 'Этот компьютер уже учтён. Снимок оставлен без изменений.'
    if (dialog) dialog.close()
    render(data)
    if (path === '/api/restore') {
      focusAfterSave = byId('feedback')
    } else if (dialog) {
      const saved = existing ? data.devices.find(device => device.isLocal)?.id
        : selected?.id || data.events[0]?.deviceId
      focusAfterSave = Array.from(byId('devices').children)
        .find(row => row.dataset.id === saved)?.querySelector('[data-action=edit]')
      if (!focusAfterSave) {
        feedback += ' Устройство скрыто текущим фильтром.'
        focusAfterSave = byId('feedback')
      }
    }
    showNotice('feedback', feedback)
  } catch (error) {
    const message = error.message || 'Не удалось получить данные.'
    if (dialog) {
      const notice = byId(dialog.id + 'Error')
      showNotice(notice.id, message)
      if (path === '/api/restore') {
        showNotice('backupPreview', '')
        showNotice(notice.id, message + ' Обновите данные перед повторной проверкой.')
      } else if (selected && error.status === 409) offerComparison(dialog, notice)
    } else {
      byId('message').textContent = message
      byId('error').hidden = false
      if (!snapshot) byId('count').textContent = 'Данные недоступны'
    }
  } finally {
    setBusy(false)
    focusAfterSave?.focus()
  }
}

function offerComparison(dialog, notice) {
  const refresh = element('button', 'Сравнить с сохранённой версией')
  refresh.type = 'button'
  refresh.onclick = async () => {
    if (busy || !selected) return
    setBusy(true)
    try {
      const data = await request('/api/desk')
      const latest = data.devices.find(device => device.id === selected.id)
      if (!latest) throw new Error('Устройство недоступно.')
      render(data)
      showNotice(notice.id, 'Сохранено в реестре')
      notice.append(element('p', [latest.name, latest.site, statuses[latest.status], latest.notes]
        .filter(Boolean).join(' · '), 'comparison'))
      const apply = element('button', 'Загрузить эту версию')
      apply.type = 'button'
      apply.onclick = () => {
        if (dialog.id === 'editor') {
          fillEditor(latest)
          byId('name').focus()
        } else {
          selected = latest
          showNotice(notice.id, '')
          byId('collect').focus()
        }
      }
      notice.append(apply)
    } catch (error) {
      showNotice(notice.id, error.message + ' Введённые данные сохранены в форме.')
      notice.append(document.createElement('br'), refresh)
    } finally {
      setBusy(false)
    }
  }
  notice.append(document.createElement('br'), refresh)
}

function reload() {
  return load('/api/desk')
}

function fillEditor(device) {
  selected = device
  byId('editorTitle').textContent = device ? 'Изменить устройство' : 'Добавить устройство'
  byId('name').value = device?.name || ''
  byId('site').value = device?.site || ''
  byId('deviceStatus').value = device?.status || 'active'
  byId('notes').value = device?.notes || ''
  showNotice('editorError', '')
}

function openEditor(device) {
  if (busy || stopped) return
  fillEditor(device)
  byId('editor').showModal()
}

function openConsent(device) {
  if (busy || stopped) return
  selected = device
  byId('consentTitle').textContent = device ? 'Обновить снимок компьютера' : 'Учесть этот компьютер'
  showNotice('consentError', '')
  byId('consent').showModal()
}

byId('form').onsubmit = event => {
  event.preventDefault()
  const body = {
    name: byId('name').value.trim(),
    site: byId('site').value.trim(),
    status: byId('deviceStatus').value,
    notes: byId('notes').value,
    version: selected?.version ?? 0
  }
  const path = selected ? '/api/devices/' + encodeURIComponent(selected.id) : '/api/devices'
  load(path, body, byId('editor'), selected ? 'Изменения сохранены.' : 'Устройство добавлено.')
}

byId('collect').onclick = () => {
  const path = selected ? '/api/local/' + encodeURIComponent(selected.id) : '/api/local'
  load(path, selected ? { version: selected.version } : {}, byId('consent'), 'Снимок компьютера сохранён.')
}

for (const dialog of document.querySelectorAll('dialog')) {
  dialog.oncancel = event => {
    if (busy) event.preventDefault()
  }
}
byId('cancel').onclick = () => byId('editor').close()
byId('decline').onclick = () => byId('consent').close()
byId('add').onclick = byId('emptyAdd').onclick = () => openEditor(null)
byId('local').onclick = byId('emptyLocal').onclick = () => openConsent(null)
byId('retry').onclick = byId('refresh').onclick = reload
byId('search').oninput = byId('sort').onchange = byId('status').onchange = renderDevices
function clearFilters() {
  byId('search').value = ''
  byId('status').value = ''
}

byId('reset').onclick = () => {
  clearFilters()
  renderDevices()
}
for (const button of document.querySelectorAll('[data-status]')) {
  button.onclick = () => {
    byId('status').value = button.dataset.status
    renderDevices()
  }
}

function csvField(value) {
  let text = String(value ?? '')
  if (/^[\s\p{Cc}\p{Cf}]*[=+@\-＝＋＠－]/u.test(text) || /^[\t\r\n]/.test(text)) {
    text = "'" + text
  }
  return '"' + text.replaceAll('"', '""') + '"'
}

byId('csv').onclick = () => {
  const rows = [['Имя', 'Площадка', 'Статус', 'Заметки', 'Этот компьютер', 'ОС', 'Архитектура',
    'Процессоров', 'Лимит памяти .NET (МиБ)', 'Снимок', 'Изменено']]
  for (const device of visible) {
    const inventory = device.inventory
    rows.push([device.name, device.site, statuses[device.status], device.notes, device.isLocal ? 'Да' : 'Нет',
      inventory?.os, inventory?.architecture, inventory?.processors, inventory?.memoryMb,
      device.collectedAt, device.updatedAt])
  }
  const content = rows.map(row => row.map(csvField).join(';')).join('\r\n')
  downloadFile(new Blob(['\uFEFF', content], { type: 'text/csv;charset=utf-8' }), 'Fleetory.csv')
}

function downloadFile(blob, name) {
  const url = URL.createObjectURL(blob)
  const link = element('a')
  link.href = url
  link.download = name
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 30000)
}

const backupDialog = byId('backupDialog')

function emptyRegistry() {
  return snapshot && !snapshot.devices.length && !snapshot.events.length
}

function resetBackup(keepSelection = false) {
  checkedBackup = null
  if (!keepSelection) byId('backupFile').value = ''
  showNotice('backupPreview', '')
  showNotice('backupDialogError', '')
  setBusy(busy)
}

byId('backup').onclick = () => {
  if (busy || stopped || !snapshot) return
  resetBackup()
  byId('restoreHint').textContent = emptyRegistry()
    ? 'После проверки подтвердите восстановление устройств и истории в пустой реестр.'
    : 'Восстановление доступно только для пустого реестра. Здесь можно скачать и проверить копию.'
  backupDialog.showModal()
}

backupDialog.onclose = () => resetBackup()
byId('closeBackup').onclick = () => backupDialog.close()

async function backupAction(action, keepSelection = false) {
  if (busy || stopped || !backupDialog.open) return
  resetBackup(keepSelection)
  setBusy(true)
  try {
    await action()
  } catch (error) {
    byId('backupFile').value = ''
    showNotice('backupDialogError', error.message)
  } finally {
    setBusy(false)
  }
}

byId('downloadBackup').onclick = () => backupAction(async () => {
  const data = await request('/api/backup')
  const blob = new Blob([JSON.stringify(data)], { type: 'application/json' })
  const stamp = new Date().toISOString().slice(0, 19).replaceAll(':', '-')
  downloadFile(blob, 'Fleetory-' + stamp + 'Z.fleetory.json')
})

byId('backupFile').onchange = event => {
  const file = event.target.files[0]
  if (!file) return resetBackup()
  backupAction(async () => {
    const data = await readBackup(file)
    const preview = await request('/api/backup/check', data)
    if (!Number.isSafeInteger(preview.devices) || preview.devices < 0 ||
        !Number.isSafeInteger(preview.events) || preview.events < 0 || typeof preview.local !== 'boolean') {
      throw new Error('Не удалось подтвердить проверку копии.')
    }
    showNotice('backupPreview', file.name + ' · Проверка пройдена. Устройств — ' + preview.devices +
      ', событий — ' + preview.events + '. ' + (preview.local ? 'Есть снимок компьютера.' : 'Снимка компьютера нет.'))
    checkedBackup = data
  }, true)
}

byId('restore').onclick = () => {
  if (busy || stopped || !checkedBackup || !emptyRegistry() || !backupDialog.open) return
  const data = checkedBackup
  checkedBackup = null
  load('/api/restore', data, backupDialog, 'Реестр и история восстановлены из резервной копии.')
}

byId('stop').onclick = async () => {
  if (busy || stopped) return
  setBusy(true)
  try {
    await stopWorkbench()
    stopped = true
  } catch (error) {
    byId('message').textContent = error.message
    byId('error').hidden = false
  } finally {
    setBusy(false)
  }
}

reload()
