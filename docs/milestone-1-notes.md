# Milestone 1: Environment and Repository

## What we built

- Python virtual environment (venv)
- Git repository with a .gitignore
- Project folder structure (backend, frontend, docs)
- GitHub repository, connected and pushed

## Problems and fixes

1. The first venv folder was incomplete, so it had no Activate.ps1. I deleted it and recreated it with `python -m venv venv`.
2. GitHub rejected my first push (error GH007) because my commit contained my real email. I switched to GitHub's noreply email and rewrote the commit with `git commit --amend --reset-author`.

## What I learned

- Relative paths like `.\venv` depend on the folder I'm currently in.
- Git history is permanent and public, so secrets and personal info must never be committed.
- `.env` goes in `.gitignore` to keep API keys out of GitHub.
