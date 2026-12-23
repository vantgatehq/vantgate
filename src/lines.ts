// Splits a byte stream into lines without ever holding more than `max` bytes of one line.
// readline buffers a line until its newline arrives, so a peer that never sends one could make
// the proxy grow without limit; here an oversized line is dropped while it is still arriving.

import { EventEmitter } from 'node:events';

/** Bytes of one message that arrive in pieces, in one buffer: kept as a list, a message sent byte by byte took 140 times its size. */
export class Bytes {
  size = 0;
  #buf = Buffer.alloc(0);

  add(piece: Uint8Array) {
    if (this.size + piece.length > this.#buf.length) {
      const next = Buffer.allocUnsafe(Math.max(256, (this.size + piece.length) * 2));
      this.#buf.copy(next, 0, 0, this.size);
      this.#buf = next;
    }
    this.#buf.set(piece, this.size);
    this.size += piece.length;
  }
  /** The text so far; empty again afterwards. */
  take(): string {
    const text = this.#buf.toString('utf8', 0, this.size);
    this.clear();
    return text;
  }
  clear() {
    this.size = 0;
    this.#buf = Buffer.alloc(0);
  }
}

export class LineReader extends EventEmitter<{ line: [string]; close: [] }> {
  #line = new Bytes();
  #skipping = false;
  #closed = false;
  #input: NodeJS.ReadableStream;

  constructor(input: NodeJS.ReadableStream, max: number, onTooLong: () => void) {
    super();
    this.#input = input;
    const take = (piece: Buffer) => {
      if (this.#skipping || !piece.length) return;
      if (this.#line.size + piece.length > max) {
        this.#line.clear();
        this.#skipping = true;
        onTooLong();
      } else this.#line.add(piece);
    };
    const flush = () => {
      if (!this.#skipping && this.#line.size) this.emit('line', this.#line.take().replace(/\r$/, ''));
      this.#line.clear();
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
