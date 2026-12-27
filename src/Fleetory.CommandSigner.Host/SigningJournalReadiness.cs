using Npgsql;

namespace Fleetory.CommandSigner.Host;

internal sealed class SigningJournalReadiness(NpgsqlDataSource source) : IHostedService
{
    public async Task<bool> IsReadyAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var command = source.CreateCommand("""
                SELECT current_user = session_user
                    AND NOT (SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication
                             FROM pg_roles WHERE rolname = current_user)
                    AND NOT EXISTS (SELECT 1 FROM pg_auth_members
                                    WHERE member = (SELECT oid FROM pg_roles WHERE rolname = current_user))
                    AND has_database_privilege(current_user, current_database(), 'CONNECT')
                    AND has_schema_privilege(current_user, 'signer', 'USAGE')
                    AND NOT has_schema_privilege(current_user, 'signer', 'CREATE')
                    AND bool_and(has_table_privilege(current_user, relation, 'SELECT')
                        AND has_table_privilege(current_user, relation, 'INSERT') = append_allowed
                        AND (append_allowed OR NOT has_any_column_privilege(current_user, relation, 'INSERT'))
                        AND NOT has_table_privilege(current_user, relation, 'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                        AND NOT has_any_column_privilege(current_user, relation, 'UPDATE,REFERENCES')
                        AND CASE WHEN current_setting('server_version_num')::int >= 170000 THEN
                            NOT has_table_privilege(current_user, relation, 'MAINTAIN')
                            ELSE true END)
                FROM (VALUES ('signer.signing_requests', true),
                             ('signer.signing_results', true),
                             ('signer.signing_rejections', true),
                             ('signer.client_certificate_revocations', false)) AS journal(relation, append_allowed);
                """);
            return await command.ExecuteScalarAsync(cancellationToken) is true;
        }
        catch (NpgsqlException) { return false; }
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (!await IsReadyAsync(cancellationToken))
        {
            throw new InvalidOperationException("Signer journal is unavailable or its runtime permissions are unsafe.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
