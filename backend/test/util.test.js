import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  stripComments, createLineIndex, snippet, levenshtein,
  parseVersion, compareVersions, satisfies,
} from '../src/util.js';

// --- stripComments: rust --------------------------------------------------

test('rust: strips line, doc and nested block comments, preserving layout', () => {
  const src = [
    '/// doc comment',
    'let a = 1; // trailing',
    '/* outer /* inner */ still comment */ let b = 2;',
  ].join('\n');
  const out = stripComments(src, 'rust');
  assert.equal(out.length, src.length);
  assert.equal(out.split('\n').length, 3);
  assert.doesNotMatch(out, /doc|trailing|inner|still/);
  assert.match(out, /let a = 1;/);
  assert.match(out, /let b = 2;/);
});

test('rust: comment markers inside strings and raw strings are kept', () => {
  const src = 'let u = "http://x"; let r = r#"/* not a comment */"#; // gone';
  const out = stripComments(src, 'rust');
  assert.match(out, /"http:\/\/x"/);
  assert.match(out, /r#"\/\* not a comment \*\/"#/);
  assert.doesNotMatch(out, /gone/);
});

test('rust: lifetimes and char literals do not open strings', () => {
  const src = "fn f<'info>(c: char) { let q = '\\''; let s = '/'; } // x";
  const out = stripComments(src, 'rust');
  assert.match(out, /'info/);
  assert.match(out, /let s = '\/';/);
  assert.doesNotMatch(out, /\/\/ x/);
});

test('rust: raw identifiers are not treated as raw strings', () => {
  const src = 'let r#type = 1; // c';
  assert.equal(stripComments(src, 'rust').trimEnd(), 'let r#type = 1;');
});

// --- stripComments: js ----------------------------------------------------

test('js: strips comments but keeps strings, templates and regexes', () => {
  const src = [
    "const u = 'http://a'; // one",
    'const t = `/* tpl */`; /* two */',
    'const re = /\\/\\/notcomment/g; const d = 4 / 2; // three',
  ].join('\n');
  const out = stripComments(src, 'js');
  assert.equal(out.length, src.length);
  assert.match(out, /'http:\/\/a'/);
  assert.match(out, /`\/\* tpl \*\/`/);
  assert.match(out, /notcomment/);
  assert.match(out, /4 \/ 2/);
  assert.doesNotMatch(out, /one|two|three/);
});

test('js: unterminated quote stops at end of line', () => {
  const out = stripComments("const a = 'oops\n// comment", 'js');
  assert.doesNotMatch(out, /comment/);
});

test('maskStrings blanks string and char contents but keeps layout', () => {
  const src = 'let s = "a{b}"; let c = \'{\'; let r = r#"x}"#; // c';
  const out = stripComments(src, 'rust', { maskStrings: true });
  assert.equal(out.length, src.length);
  assert.doesNotMatch(out, /[{}]/);
  assert.match(out, /let s = "    ";/);
  const js = stripComments('const a = "x//y"; // z', 'js', { maskStrings: true });
  assert.equal(js.trimEnd(), 'const a = "    ";');
});

test('stripComments rejects unknown languages', () => {
  assert.throws(() => stripComments('x', 'python'));
});

// --- line index / snippet -------------------------------------------------

test('createLineIndex maps offsets to 1-based lines', () => {
  const src = 'a\nbb\r\nccc';
  const idx = createLineIndex(src);
  assert.equal(idx.lineCount, 3);
  assert.equal(idx.lineOf(0), 1);
  assert.equal(idx.lineOf(2), 2);
  assert.equal(idx.lineOf(src.indexOf('ccc')), 3);
  assert.equal(idx.lineText(2), 'bb');
  assert.equal(idx.lineText(9), '');
});

test('snippet marks the target line with context', () => {
  const src = ['one', 'two', 'three', 'four', 'five'].join('\n');
  assert.equal(snippet(src, 3, 1), '  2 | two\n> 3 | three\n  4 | four');
  assert.equal(snippet(src, 99), '');
});

// --- levenshtein ----------------------------------------------------------

test('levenshtein distances', () => {
  assert.equal(levenshtein('kitten', 'sitting'), 3);
  assert.equal(levenshtein('', 'abc'), 3);
  assert.equal(levenshtein('@solana/web3.js', '@solana/web3.js'), 0);
  assert.equal(levenshtein('@solana/web3.js', '@solana/web-3.js'), 1);
  assert.equal(levenshtein('@solana/web3.js', '@solaan/web3.js'), 2);
  // early exit returns max+1
  assert.equal(levenshtein('abcdef', 'uvwxyz', 2), 3);
  assert.equal(levenshtein('a', 'abcdefgh', 2), 3);
});

// --- semver ---------------------------------------------------------------

test('parseVersion / compareVersions', () => {
  assert.deepEqual(parseVersion('v1.95.6'), { major: 1, minor: 95, patch: 6, prerelease: [] });
  assert.equal(parseVersion('1.2'), null);
  assert.equal(parseVersion('latest'), null);
  assert.equal(compareVersions('1.95.8', '1.95.7'), 1);
  assert.equal(compareVersions('1.0.0-beta', '1.0.0'), -1);
  assert.equal(compareVersions('1.0.0-alpha.2', '1.0.0-alpha.10'), -1);
  assert.equal(compareVersions('1.0.0-alpha', '1.0.0-alpha.1'), -1);
  assert.equal(compareVersions('2.0.0', '2.0.0'), 0);
});

test('satisfies: npm ranges', () => {
  const cases = [
    ['1.95.6', '^1.95.0', true],
    ['1.95.6', '^1.95.8', false],
    ['1.95.6', '~1.95.5', true],
    ['1.95.6', '~1.94.0', false],
    ['1.95.6', '1.95.6', true],
    ['1.95.6', '=1.95.8', false],
    ['1.95.6', '>=1.95.8', false],
    ['1.95.6', '>= 1.90.0 < 1.96.0', true],
    ['1.95.6', '1.95.x', true],
    ['1.95.6', '1.x', true],
    ['1.95.6', '*', true],
    ['1.95.6', '', true],
    ['1.95.6', '1.90.0 - 1.95', true],
    ['1.96.0', '1.90.0 - 1.95', false],
    ['1.95.6', '<1.95.6 || >1.95.7', false],
    ['1.95.8', '<1.95.6 || >1.95.7', true],
    ['0.2.5', '^0.2.3', true],
    ['0.3.0', '^0.2.3', false],
    ['0.0.4', '^0.0.3', false],
    ['1.3.0', '>1.2', true],
    ['1.2.9', '>1.2', false],
    ['1.2.9', '<=1.2', true],
    ['1.3.0', '<=1.2', false],
  ];
  for (const [v, r, want] of cases) {
    assert.equal(satisfies(v, r), want, `${v} in "${r}"`);
  }
});

test('satisfies: returns null for non-ranges', () => {
  assert.equal(satisfies('1.0.0', 'latest'), null);
  assert.equal(satisfies('1.0.0', 'github:user/repo'), null);
  assert.equal(satisfies('1.0.0', 'https://example.com/x.tgz'), null);
  assert.equal(satisfies('not-a-version', '^1.0.0'), null);
});

test('satisfies: cargo requirements', () => {
  const cargo = { cargo: true };
  assert.equal(satisfies('1.0.9', '1.0', cargo), true); // bare = caret
  assert.equal(satisfies('2.0.0', '1.0', cargo), false);
  assert.equal(satisfies('4.1.2', '>=4.0, <4.1.3', cargo), true);
  assert.equal(satisfies('4.1.3', '>=4.0, <4.1.3', cargo), false);
  assert.equal(satisfies('1.2.4', '=1.2.3', cargo), false);
  assert.equal(satisfies('1.2.9', '~1.2', cargo), true);
});
