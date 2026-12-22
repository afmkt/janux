/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react, { reactCompilerPreset } from '@vitejs/plugin-react'
import babel from '@rolldown/plugin-babel'
import { resolve } from 'path'


// https://vite.dev/config/
export default defineConfig({
  plugins: [
    react(),
    babel({ presets: [reactCompilerPreset()] }),
    // The brand theme hook (/brand.css — the shipped default theme slot,
    // docs/customization.md Build contract) must be the LAST stylesheet in
    // <head>: Vite injects the built bundle <link> tags at the end of head,
    // so a source-HTML brand.css link would otherwise land BEFORE the
    // component CSS. Cascade order is part of the contract: bundles first,
    // brand.css last, so an operator theme wins any conflict. enforce:'post'
    // runs this after Vite's own HTML injection.
    {
      name: 'brand-css-last',
      enforce: 'post',
      transformIndexHtml(html: string) {
        const m = html.match(/<link[^>]*\/brand\.css[^>]*>/)
        if (!m) return html
        const tag = m[0]
        return html.replace(tag, '').replace('</head>', `    ${tag}\n  </head>`)
      },
    },
  ],
  build: {
    // CSS feature-downgrade floor, pinned to the light-dark() baseline
    // (Chrome/Edge 123, Safari 17.5, Firefox 120). Vite 8 processes CSS with
    // Lightning CSS in two stages that read DIFFERENT target knobs: the
    // transform stage takes `css.lightningcss.targets`, the minify stage
    // takes `convertTargets(build.cssTarget)` (which defaults to the JS
    // target, "baseline-widely-available", mapping to no browser versions at
    // all). With no floor, Lightning CSS's broad-compatibility default
    // rewrites the captcha widget's light-dark() palette into a
    // var(--lightningcss-light,…)var(--lightningcss-dark,…) polyfill whose
    // companion custom-property definitions it never emits: every --altcha-*
    // colour resolves to two concatenated oklch() values, so the
    // appearance:none checkbox draws no border/background and the login page
    // shows "I'm not a robot" beside an invisible, unfindable click target.
    // Pinning both knobs keeps the native function; the two lists must move
    // together.
    cssTarget: ['chrome123', 'edge123', 'safari17.5', 'firefox120'],
    rollupOptions: {
      input: {
        login: resolve(__dirname, 'login.html'),
        consent: resolve(__dirname, 'consent.html'),
        device: resolve(__dirname, 'device.html'),
        admin: resolve(__dirname, 'admin.html'),
        editor: resolve(__dirname, 'editor.html'),
      },
    },
  },
  // The transform-stage half of the CSS floor documented at build.cssTarget
  // above: encoded as (major << 16) | (minor << 8) per Lightning CSS.
  css: {
    lightningcss: {
      targets: {
        chrome: 123 << 16,
        edge: 123 << 16,
        safari: (17 << 16) | (5 << 8),
        firefox: 120 << 16,
      },
    },
  },
  // Vitest runs the unit/api suite (src/**/*.test.ts). The browser-driven
  // specs under e2e/*.spec.ts belong to Playwright (npm run e2e); letting
  // Vitest collect them makes it import @playwright/test, which rejects the
  // test.describe() calls (two runners fighting the same files).
  test: {
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      'e2e/**',
      '**/.{idea,git,cache,output,temp}/**',
    ],
  },
  server: {
    proxy: {
      '/api': {
        target: "http://127.0.0.1:8080",
        changeOrigin: true,
      },
      '/.well-known': {
        target: "http://127.0.0.1:8080",
        changeOrigin: true,
      },
      '/authorize': {
        target: "http://127.0.0.1:8080",
        changeOrigin: true,
      },
      '/consent': {
        target: "http://127.0.0.1:8080",
        changeOrigin: true,
      },
      '/device-login': {
        target: "http://127.0.0.1:8080",
        changeOrigin: true,
      },
    },
  },
})
