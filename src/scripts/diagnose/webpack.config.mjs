import * as path from 'node:path'
import { fileURLToPath } from 'node:url'
import webpack from 'webpack'

const here = path.dirname(fileURLToPath(import.meta.url))
export default () => ({
    mode: 'production',
    target: 'node20',
    entry: path.join(here, 'entry.ts'),
    output: { path: path.resolve(here, '../../extras'), filename: 'ghostshell-diagnose.cjs' },
    resolve: { extensions: ['.ts', '.js'] },
    module: { rules: [{ test: /\.ts$/, use: { loader: 'ts-loader', options: { transpileOnly: true } } }] },
    plugins: [new webpack.BannerPlugin({ banner: 'GHOSTSHELL network diagnostics. Run with Node.js 20 or later.' })],
})
