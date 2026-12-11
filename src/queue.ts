/**
 * Runs work after the response is queued so a slow scan does not hold the HTTP call.
 * setImmediate yields the current turn; the handler must not await enqueue().
 */
export class TaskQueue {
  private tail: Promise<void> = Promise.resolve();

  enqueue(task: () => Promise<void>): void {
    this.tail = this.tail.then(
      () =>
        new Promise<void>((resolve) => {
          setImmediate(() => {
            task().then(
              () => resolve(),
              () => resolve(),
            );
          });
        }),
    );
  }

  whenIdle(): Promise<void> {
    return this.tail;
  }
}
