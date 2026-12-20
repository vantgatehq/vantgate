// `vantgate feedback`: a link to a GitHub issue form with the version and platform already filled in.
// Nothing is sent: the user reads the form in their browser and decides what to submit.
import { arch, platform, release } from 'node:os';

const FORM = 'https://github.com/vantgatehq/vantgate/issues/new';

export function feedbackUrl(version: string, kind: 'feedback' | 'bug' | 'false-positive' | 'feature' = 'feedback'): string {
  const q = new URLSearchParams({ template: `${kind}.yml`, version, environment: `${platform()} ${release()} ${arch()}, Node ${process.versions.node}` });
  return `${FORM}?${q}`;
}
