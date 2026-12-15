import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import ts from 'typescript';

function conditionalRegistrations(file) {
  const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest);
  const names = new Set();
  function addBindings(bindings) {
    if (!bindings) return;
    if (ts.isNamespaceImport(bindings)) names.add(bindings.name.text);
    else if (ts.isIdentifier(bindings)) names.add(bindings.text);
    else if (ts.isNamedImports(bindings) || ts.isObjectBindingPattern(bindings)) {
      for (const { name, propertyName } of bindings.elements) {
        if (['test', 'it', 'suite', 'describe', 'default'].includes((propertyName ?? name).text)) names.add(name.text);
      }
    }
  }
  for (const statement of source.statements) {
    if (ts.isImportDeclaration(statement) && statement.moduleSpecifier.text === 'node:test') {
      addBindings(statement.importClause?.name);
      addBindings(statement.importClause?.namedBindings);
    }
    if (ts.isVariableStatement(statement)) {
      for (const { name, initializer } of statement.declarationList.declarations) {
        if (initializer && ts.isCallExpression(initializer) && initializer.expression.text === 'require' &&
            initializer.arguments[0]?.text === 'node:test') addBindings(name);
      }
    }
  }
  const violations = [];
  function visit(node, conditional = false) {
    if (conditional && ts.isCallExpression(node)) {
      let callee = node.expression;
      while (ts.isPropertyAccessExpression(callee)) callee = callee.expression;
      if (ts.isIdentifier(callee) && names.has(callee.text)) {
        const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
        violations.push(`${file}:${line + 1}`);
      }
    }
    const guarded = conditional || ts.isIfStatement(node) || ts.isSwitchStatement(node) ||
      ts.isConditionalExpression(node) || (ts.isBinaryExpression(node) &&
        [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(node.operatorToken.kind));
    ts.forEachChild(node, child => visit(child, guarded));
  }
  if (names.size) visit(source);
  return violations;
}

test('Node tests register unconditionally across platforms', () => {
  const violations = readdirSync('test', { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile() && /\.[cm]?[jt]s$/.test(entry.name))
    .flatMap(entry => conditionalRegistrations(join(entry.parentPath, entry.name)));
  assert.deepEqual(violations, [], 'Register tests unconditionally and assert platform behavior inside the test');
});
