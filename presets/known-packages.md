# known-packages.br

Names of about 6,000 much used packages: 3,000 of npm, 2,500 of PyPI, 500 of crates.io. Vantgate goes by them only when a registry does not answer. `scripts/known-packages.mjs` in the source repository makes the list. It leaves out names their registry does not know and those younger than 30 days.

- **npm and crates.io:** counted by that script from the public npm registry and the public crates.io index: the packages that most other packages depend on, and for crates.io also the well-known programs and libraries the count starts from.
- **PyPI:** taken from [Top PyPI Packages, release 2026.10.1](https://doi.org/10.5281/zenodo.23082845) by Hugo van Kemenade and others, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes: the first 2,500 names only, in lower case and in alphabetical order, without the download counts. It is made from [PyPI's public download data](https://docs.pypi.org/api/bigquery/), also under CC BY 4.0.
