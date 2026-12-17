const byteUnits = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'] as const

function trimFixed(value: number, digits: number): string {
  return value.toFixed(digits).replace(/\.0+$/, '')
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return '—'
  let value = bytes
  let unitIndex = 0
  while (value >= 1024 && unitIndex < byteUnits.length - 1) {
    value /= 1024
    unitIndex += 1
  }
  if (unitIndex === 0) return `${Math.round(value)} B`
  return `${trimFixed(value, 1)} ${byteUnits[unitIndex]}`
}

export function formatRate(bytesPerSecond: number | null): string {
  if (bytesPerSecond === null || !Number.isFinite(bytesPerSecond) || bytesPerSecond < 0) return '—'
  return `${formatBytes(bytesPerSecond)}/秒`
}

export function formatPercent(percent: number | null): string {
  if (percent === null || !Number.isFinite(percent)) return '—'
  const bounded = Math.min(100, Math.max(0, percent))
  return `${trimFixed(bounded, 1)}%`
}

export function formatLoad(value: number | null): string {
  if (value === null || !Number.isFinite(value) || value < 0) return '—'
  return value.toFixed(2)
}

export function formatLoads(first: number | null, second: number | null, third: number | null): string {
  return [formatLoad(first), formatLoad(second), formatLoad(third)].join(' / ')
}

export function formatUptime(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return '—'
  const total = Math.floor(seconds)
  if (total < 60) return '不到 1 分钟'
  const days = Math.floor(total / 86400)
  const hours = Math.floor((total % 86400) / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  if (days > 0) return hours > 0 ? `${days} 天 ${hours} 小时` : `${days} 天`
  if (hours > 0) return minutes > 0 ? `${hours} 小时 ${minutes} 分钟` : `${hours} 小时`
  return `${Math.max(1, minutes)} 分钟`
}

export function formatClock(iso: string | null): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = (value: number): string => String(value).padStart(2, '0')
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

export function architectureLabel(architecture: string): string {
  const normalized = architecture.trim().toLowerCase()
  switch (normalized) {
    case 'amd64':
    case 'x86_64':
      return '64 位 x86（amd64）'
    case 'arm64':
    case 'aarch64':
      return '64 位 ARM（arm64）'
    case '386':
    case 'x86':
      return '32 位 x86（386）'
    case 'arm':
    case 'armv7l':
      return '32 位 ARM（arm）'
    case '':
    case 'unknown':
      return '暂不可用'
    default:
      return architecture
  }
}

export function barWidth(percent: number | null): string {
  if (percent === null || !Number.isFinite(percent)) return '0%'
  return `${Math.min(100, Math.max(0, percent))}%`
}
