# Starter templates (false-positive check)

Trimmed copies of popular starter templates, pinned to a commit. Binary assets are cut to their first 1 KB (the header is what the scanner reads). All are MIT licensed by their authors; their notices are in [LICENSES.md](LICENSES.md).

| Folder | Source | Commit |
| --- | --- | --- |
| `vite-react-ts` | [vitejs/vite](https://github.com/vitejs/vite) `packages/create-vite/template-react-ts` | `c126c33a8bf9d7b7ad0adce2a37d8b434c6a76c3` |
| `next-app-tailwind` | [vercel/next.js](https://github.com/vercel/next.js) `packages/create-next-app/templates/app-tw/ts` | `51b0760161feed544c10b83d4b4400088b159745` |
| `hardhat-mocha-ethers` | [NomicFoundation/hardhat](https://github.com/NomicFoundation/hardhat) `packages/hardhat/templates/02-mocha-ethers` | `a2bc2c1827b8b6aabf70770224b945a1815b0fe5` |
| `express-mvc` | [expressjs/express](https://github.com/expressjs/express) `examples/mvc` | `43fca52d28a422c8be48fd489cbd4f2d6152bab6` |

Expected result: one medium `remote-dependency` finding, because the Hardhat template installs `forge-std` from GitHub rather than npm. That finding is accurate, and the test keeps it visible.
