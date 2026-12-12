import js from '@eslint/js'
import globals from 'globals'

export default [
  { ignores: ['dist/**', 'test-results/**'] },
  js.configs.recommended,
  { files: ['*.js', 'test/*.js', 'e2e/*.js'], languageOptions: { globals: globals.node } },
  { rules: {
    eqeqeq: ['error', 'always', { null: 'ignore' }], 'prefer-const': 'error',
    'no-warning-comments': ['error', { terms: ['todo','fixme'] }]
  } },
  { files: ['src/*.js'], languageOptions: { globals: globals.browser } }
]
