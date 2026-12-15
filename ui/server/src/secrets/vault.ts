export class SecretVault {
  private readonly store = new Map<string, Map<string, string>>();

  set(jobId: string, name: string, value: string): void {
    let m = this.store.get(jobId);
    if (m === undefined) { m = new Map(); this.store.set(jobId, m); }
    m.set(name, value);
  }
  get(jobId: string, name: string): string | undefined {
    return this.store.get(jobId)?.get(name);
  }
  listNames(jobId: string): string[] {
    return [...(this.store.get(jobId)?.keys() ?? [])];
  }
  delete(jobId: string): void {
    this.store.delete(jobId);
  }
}
