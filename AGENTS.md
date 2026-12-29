# Workspace Rules

## Git Commit and Push

- Always commit and push changes after completing each meaningful unit of work so nothing is missed and progress is tracked in remote git history.
- Use simple, humanized, and clear commit messages explaining what changed and why.
- Verify `git status` before finishing a task to ensure no unintended uncommitted changes remain.

## Branch Policy

- All application, test, and documentation development happens strictly on the `main` branch.
- Verify the active branch (`git branch --show-current`) before committing and pushing.
- Leave the isolated orphan `witness-log` branch untouched unless explicitly performing external witness workflow maintenance.

