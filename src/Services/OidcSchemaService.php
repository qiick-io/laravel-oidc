<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Config;

/**
 * Compares the live deployment schema with the package's storage contract.
 *
 * @internal Not part of the public API.
 */
final class OidcSchemaService
{
    /** @return list<string> Schema mismatches; a disabled, uninstalled package may have no tables. */
    public function problems(Builder $schema, bool $isEnabled): array
    {
        /** @var array{tables: array<string, array{columns: array<string, array{string, bool}>, indexes: array<string, list<string>>, case_exact: list<string>}>, types: array<string, array<string, string>>, collations: array<string, list<string|null>>} $contract */
        $contract = require __DIR__.'/../../database/schema/oidc.php';
        $driver = $schema->getConnection()->getDriverName();
        $types = $contract['types'][$driver] ?? $contract['types']['mysql'];
        $collations = $contract['collations'][$driver] ?? [];
        $missingTables = [];
        $problems = [];

        foreach ($contract['tables'] as $table => $expected) {
            try {
                // Laravel's schema metadata methods read from the writer.
                /**
                 * Laravel 12's builder PHPDoc omits the collation supplied by its query processors.
                 *
                 * @var array<string, array{type: string, nullable: bool, collation: ?string}> $columns
                 */
                $columns = array_column($schema->getColumns($table), null, 'name');

                if ($columns === []) {
                    $missingTables[] = "Table [{$table}] is missing or not visible.";

                    continue;
                }

                if ($driver === 'mariadb' && in_array('longtext', array_column($columns, 'type'), true)) {
                    $columns = $this->normaliseMariaDbJsonColumns($schema, $table, $columns);
                }

                $problems = [
                    ...$problems,
                    ...$this->columnProblems($table, $columns, $expected['columns'], $types, $expected['case_exact'], $collations),
                    ...$this->indexProblems($schema, $table, $expected['indexes']),
                ];

                if ($table === 'user_identities') {
                    $users = Config::string('oidc.users.table', 'users');
                    $problems = [...$problems, ...$this->foreignKeyProblems($schema, $table, ['user_id' => [$users, 'cascade']])];
                }
            } catch (QueryException) {
                $problems[] = "Unable to inspect table [{$table}] on the write connection.";
            }
        }

        if (! $isEnabled && count($missingTables) === count($contract['tables'])) {
            return [];
        }

        return [...$missingTables, ...$problems];
    }

    /**
     * Laravel before 13.46 reports MariaDB JSON as longtext. Recover the type
     * only when the server enforces JSON validity for that column.
     *
     * @param  array<string, array{type: string, nullable: bool, collation: ?string}>  $columns
     * @return array<string, array{type: string, nullable: bool, collation: ?string}>
     */
    private function normaliseMariaDbJsonColumns(Builder $schema, string $table, array $columns): array
    {
        $connection = $schema->getConnection();
        /** @var list<object{column_name: string}> $jsonColumns */
        $jsonColumns = $connection->selectFromWriteConnection(<<<'SQL'
            select column_metadata.column_name
            from information_schema.columns as column_metadata
            where column_metadata.table_schema = schema()
                and column_metadata.table_name = ? and column_metadata.data_type = 'longtext'
                and exists (
                    select 1 from information_schema.check_constraints as constraint_metadata
                    where constraint_metadata.constraint_schema = column_metadata.table_schema
                        and constraint_metadata.table_name = column_metadata.table_name
                        and constraint_metadata.check_clause = concat('json_valid(`', replace(column_metadata.column_name, '`', '``'), '`)')
                )
            SQL, [$connection->getTablePrefix().$table]);

        foreach ($jsonColumns as $column) {
            if (($columns[$column->column_name]['type'] ?? null) === 'longtext') {
                $columns[$column->column_name]['type'] = 'json';
            }
        }

        return $columns;
    }

    /**
     * @param  array<string, array{type: string, nullable: bool, collation: ?string}>  $columns
     * @param  array<string, array{string, bool}>  $expectedColumns
     * @param  array<string, string>  $types
     * @param  list<string>  $caseExactColumns
     * @param  list<string|null>  $collations
     * @return list<string>
     */
    private function columnProblems(string $table, array $columns, array $expectedColumns, array $types, array $caseExactColumns, array $collations): array
    {
        $problems = [];

        foreach ($expectedColumns as $column => [$type, $isNullable]) {
            $name = "{$table}.{$column}";
            $actual = $columns[$column] ?? null;

            if ($actual === null) {
                $problems[] = "Column [{$name}] is missing.";

                continue;
            }

            if (preg_match('~\A(?:'.$types[$type].')\z~', $actual['type']) !== 1) {
                $problems[] = "Column [{$name}] must use {$type}; found {$actual['type']}.";
            }

            if ($actual['nullable'] !== $isNullable) {
                $nullability = $isNullable ? 'allow NULL' : 'be NOT NULL';
                $problems[] = "Column [{$name}] must {$nullability}.";
            }

            if (in_array($column, $caseExactColumns, true) && ! in_array($actual['collation'], $collations, true)) {
                $problems[] = "Column [{$name}] must use a case-exact collation.";
            }
        }

        return $problems;
    }

    /**
     * @param  array<string, list<string>>  $expectedIndexes
     * @return list<string>
     */
    private function indexProblems(Builder $schema, string $table, array $expectedIndexes): array
    {
        $actualIndexes = [];

        foreach ($schema->getIndexes($table) as $index) {
            $kind = $index['primary'] ? 'primary' : ($index['unique'] ? 'unique' : 'index');
            $actualIndexes[$kind][] = implode(', ', $index['columns']);
        }

        $problems = [];

        foreach ($expectedIndexes as $kind => $indexColumns) {
            foreach (array_diff($indexColumns, $actualIndexes[$kind] ?? []) as $missingColumns) {
                $problems[] = "Missing {$kind} on [{$table} ({$missingColumns})].";
            }
        }

        if ($table === 'user_identities' && in_array('user_id, issuer', $actualIndexes['unique'] ?? [], true)) {
            $problems[] = 'Obsolete unique key on [user_identities (user_id, issuer)] prevents linking multiple providers.';
        }

        return $problems;
    }

    /**
     * @param  array<string, array{string, string}>  $expectedForeignKeys
     * @return list<string>
     */
    private function foreignKeyProblems(Builder $schema, string $table, array $expectedForeignKeys): array
    {
        $actualForeignKeys = [];

        /**
         * Laravel 12's builder PHPDoc leaves the foreign key rows untyped.
         *
         * @var list<array{columns: list<string>, foreign_table: string, foreign_columns: list<string>, on_delete: ?string}> $foreignKeys
         */
        $foreignKeys = $schema->getForeignKeys($table);

        foreach ($foreignKeys as $foreignKey) {
            $actualForeignKeys[] = [$foreignKey['columns'], $foreignKey['foreign_table'], $foreignKey['foreign_columns'], $foreignKey['on_delete']];
        }

        $problems = [];

        foreach ($expectedForeignKeys as $column => [$reference, $deleteAction]) {
            $prefixedReference = $schema->getConnection()->getTablePrefix().$reference;

            if (! in_array([[$column], $prefixedReference, ['id'], $deleteAction], $actualForeignKeys, true)) {
                $problems[] = "Foreign key [{$table}.{$column}] must reference [{$reference}.id] with ON DELETE {$deleteAction}.";
            }
        }

        return $problems;
    }
}
