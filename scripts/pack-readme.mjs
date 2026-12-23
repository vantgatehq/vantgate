// The npm package carries only README.md of the guides. Before packing, its links to files that stay out of the
// package are pointed at this version's tag on GitHub; after packing the file is put back.
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';

const REPO = 'https://github.com/vantgatehq/vantgate/blob';

/** `packaged`: the top-level files that are in the package, so a link to them works where the package is installed. */
export function packedReadme(text, version, packaged) {
  return text
    .replace(/\]\(((?!https?:|#|mailto:)[^)#\s]+)/g, (all, file) => (packaged.includes(file) ? all : `](${REPO}/v${version}/${file}`))
    .replaceAll(`${REPO}/main/`, `${REPO}/v${version}/`);
}

if (process.argv[1] && import.meta.filename === process.argv[1]) {
  // npm packs every file whose name starts with "readme", so the Korean one steps aside while the package is made.
  const aside = '.packing';
  if (process.argv[2] === 'restore') {
    for (const f of ['README.md', 'README.ko.md']) if (existsSync(`${aside}/${f}`)) renameSync(`${aside}/${f}`, f);
    rmSync(aside, { recursive: true, force: true });
  } else if (!existsSync(aside)) {
    const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
    const text = readFileSync('README.md', 'utf8');
    mkdirSync(aside);
    writeFileSync(`${aside}/README.md`, text);
    renameSync('README.ko.md', `${aside}/README.ko.md`);
    writeFileSync('README.md', packedReadme(text, pkg.version, pkg.files));
  }
}
