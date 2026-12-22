export function offlineInstallArgs(pnpm: string, checkout: string, prefix: string, archive: string): string[] {
  return [pnpm, '--dir', prefix, 'add', '--offline', '--ignore-scripts', '--save-exact', archive];
}
