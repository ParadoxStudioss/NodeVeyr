import tokens from '../../../branding/design-system/tokens.json'

function kebab(name: string) {
  return name.replace(/[A-Z]/g, part => '-' + part.toLowerCase())
}
const units = { color: '', font: '', space: 'px', radius: 'px', layout: 'px', motion: 'ms' }

export function tokenCSS() {
  const values: string[] = []
  for (const [section, unit] of Object.entries(units)) {
    for (const [key, value] of Object.entries(tokens[section as keyof typeof units])) {
      if (typeof value !== 'object') values.push('--nv-' + section + '-' + kebab(key) + ': ' + value + (typeof value === 'number' ? unit : '') + ';')
    }
  }
  return ':root {\n  ' + values.join('\n  ') + '\n}\n'
}
