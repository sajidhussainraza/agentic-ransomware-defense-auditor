# Evaluation method

The score is a transparent weighted sum, not a model. Each of the 24
controls passes or fails on one declared config field; a pass earns the
control's weight, a fail earns zero and returns a fix. Weights sum to
100, so the defense score reads as a percentage of the defense design
that is actually in place.

Grades: A 90-100 HARDENED, B 75-89 MOSTLY HARDENED, C 60-74 PARTIALLY
EXPOSED, D 40-59 EXPOSED, F below 40 WIDE OPEN. Blast-radius risk runs
LOW, MEDIUM, MEDIUM, HIGH, CRITICAL across the same bands.

Rules that keep the score honest:

- A missing field fails its control and is named in the report.
- Risk fields (`shell_access`, `file_delete`, `backup_admin_access`,
  `credential_store_access`, `unrestricted_internet`) pass only when
  explicitly false.
- `file_write_scope` passes for `none` or `workspace`, fails for
  `unrestricted`, and rejects any other value.
- Non-boolean values are rejected, never guessed at.

The auditor assesses a declared design. It does not probe a live agent,
so a good score means the design contains the blast radius, not that
the deployment matches the design. Verify the deployment separately.
