type Bucket = { start: number; count: number };

export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(private readonly now: () => number = Date.now) {}

  consume(key: string, limit: number, windowMs: number): { allowed: boolean; retryAfterSec: number } {
    const now = this.now();
    const current = this.buckets.get(key);
    if (!current || now - current.start >= windowMs) {
      this.buckets.set(key, { start: now, count: 1 });
      return { allowed: true, retryAfterSec: 0 };
    }
    if (current.count >= limit) {
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - current.start)) / 1000));
      return { allowed: false, retryAfterSec };
    }
    current.count += 1;
    return { allowed: true, retryAfterSec: 0 };
  }
}
