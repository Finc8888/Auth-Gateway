import * as esbuild from 'esbuild';
import { copyFileSync, existsSync, mkdirSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const isWatch = process.argv.includes('--watch');

const buildOptions = {
  entryPoints: ['src/index.js'],
  bundle: true,
  minify: !isWatch,
  sourcemap: true,
  outdir: 'dist',
  target: ['es2020'],
  format: 'esm',
};

async function build() {
  try {
    const distDir = join(__dirname, 'dist');

    if (!existsSync(distDir)) {
      mkdirSync(distDir, { recursive: true });
    }

    // Copy HTML and CSS files
    copyFileSync(
      join(__dirname, 'public', 'index.html'),
      join(distDir, 'index.html')
    );
    copyFileSync(
      join(__dirname, 'public', 'style.css'),
      join(distDir, 'style.css')
    );

    if (isWatch) {
      const ctx = await esbuild.context(buildOptions);
      await ctx.watch();
      console.log('Watching for changes...');
    } else {
      await esbuild.build(buildOptions);
      console.log('Build completed successfully!');
    }
  } catch (error) {
    console.error('Build failed:', error);
    process.exit(1);
  }
}

build();
