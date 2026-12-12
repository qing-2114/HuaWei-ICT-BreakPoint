import js from '@eslint/js'
import globals from 'globals'

const noCommentsPlugin = {
  rules: {
    'no-comments': {
      meta: { type: 'problem', schema: [] },
      create(context) {
        return {
          Program() {
            for (const comment of context.sourceCode.getAllComments()) {
              context.report({ loc: comment.loc, message: 'Comments are forbidden in source code' })
            }
          }
        }
      }
    }
  }
}

export default [
  { ignores: ['dist/**', 'test-results/**', 'playwright-report/**'] },
  js.configs.recommended,
  { files: ['*.js', 'test/*.js', 'e2e/*.js'], languageOptions: { globals: globals.node } },
  {
    plugins: { local: noCommentsPlugin },
    rules: {
      eqeqeq: ['error', 'always', { null: 'ignore' }],
      'prefer-const': 'error',
      'no-var': 'error',
      'local/no-comments': 'error'
    }
  },
  { files: ['src/*.js'], languageOptions: { globals: globals.browser } }
]
