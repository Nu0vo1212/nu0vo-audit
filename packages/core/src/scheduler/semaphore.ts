export class Semaphore {
  private permits: number;
  private waiters: Array<() => void> = [];

  constructor(permits: number) {
    this.permits = Math.max(1, Math.floor(permits));
  }

  async acquire(): Promise<() => void> {
    if (this.permits > 0) {
      this.permits--;
      return this.makeReleaser();
    }
    await new Promise<void>((resolve) => {
      this.waiters.push(resolve);
    });
    return this.makeReleaser();
  }

  private makeReleaser(): () => void {
    let done = false;
    return () => {
      if (done) return;
      done = true;
      this.release();
    };
  }

  private release(): void {
    const next = this.waiters.shift();
    if (next) next();
    else this.permits++;
  }

  get available(): number {
    return this.permits;
  }

  get waiting(): number {
    return this.waiters.length;
  }
}
