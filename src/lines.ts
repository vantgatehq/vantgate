// Splits a byte stream into lines without ever holding more than `max` bytes of one line.
// readline buffers a line until its newline arrives, so a peer that never sends one could make
// the proxy grow without limit; here an oversized line is dropped while it is still arriving.

import { EventEmitter } from 'node:events';

export class LineReader extends EventEmitter<{ line: [string]; close: [] }> {
  #parts: Buffer[] = [];
  #size = 0;
  #skipping = false;
  #closed = false;
  #input: NodeJS.ReadableStream;

  constructor(input: NodeJS.ReadableStream, max: number, onTooLong: () => void) {
    super();
    this.#input = input;
    const take = (piece: Buffer) => {
      if (this.#skipping || !piece.length) return;
      this.#size += piece.length;
      if (this.#size > max) {
        this.#parts = [];
        this.#size = 0;
        this.#skipping = true;
        onTooLong();
      } else this.#parts.push(piece);
    };
    const flush = () => {
      if (!this.#skipping && this.#size) this.emit('line', Buffer.concat(this.#parts).toString('utf8').replace(/\r$/, ''));
      this.#parts = [];
      this.#size = 0;
      this.#skipping = false;
    };
    input.on('data', (chunk: Buffer | string) => {
      let buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      for (let nl = buf.indexOf(10); nl >= 0; nl = buf.indexOf(10)) {
        take(buf.subarray(0, nl));
        flush();
        buf = buf.subarray(nl + 1);
      }
      take(buf);
    });
    input.on('end', () => {
      flush();
      this.emit('close');
    });
  }

  /**
   * Writes lines to `out`, and stops reading here while `out` cannot take more, so a slow reader makes the
   * writer wait, as it would without vantgate in between, instead of filling memory.
   */
  into(out: NodeJS.WritableStream): (line: string) => void {
    let waiting = false;
    return (line) => {
      if (out.write(line + '\n') || waiting) return;
      waiting = true;
      this.#input.pause();
      out.once('drain', () => {
        waiting = false;
        if (!this.#closed) this.#input.resume();
      });
    };
  }

  /** Stops reading; pending partial input is discarded. */
  close() {
    this.#closed = true;
    this.#input.removeAllListeners('data');
    this.#input.pause();
  }
}
