import type { Usage } from '../types.ts';

export class Budget {
  limit: number;
  used = 0;
  reserved = 0;

  constructor(limit: number) {
    this.limit = limit;
  }

  get unlimited(): boolean {
    return this.limit <= 0;
  }

  canSpend(estimate: number): boolean {
    return this.unlimited || this.used + this.reserved + estimate <= this.limit;
  }

  reserve(estimate: number): void {
    this.reserved += estimate;
  }

  release(estimate: number): void {
    this.reserved = Math.max(0, this.reserved - estimate);
  }

  commit(u: Usage): void {
    this.used += (u.input ?? 0) + (u.output ?? 0);
  }

  get exhausted(): boolean {
    return !this.unlimited && this.used + this.reserved >= this.limit;
  }

  snapshot(): { limit: number; used: number; exhausted: boolean } {
    return { limit: this.limit, used: this.used, exhausted: this.exhausted };
  }
}
