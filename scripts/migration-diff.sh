#!/usr/bin/env bash
#
# migration-diff.sh BASE HEAD: what a deploy from BASE to HEAD does to the
# database schema (PRD 31, the migration approval gate).
#
# Prints a Markdown summary -- to $GITHUB_STEP_SUMMARY in Actions, so the
# approver of the protected environment reads it on the run page before
# approving -- and writes `changed=true|false` to $GITHUB_OUTPUT.
#
# Fails when an EXISTING migration was edited, renamed or deleted: a
# migration that already ran somewhere never runs again, so editing it
# changes nothing on those databases and silently forks the schema.
#
# Flags the statements worth a second look -- drops, type changes, NOT NULL
# on an existing column, bulk deletes and updates, and no-transaction
# migrations (CREATE INDEX CONCURRENTLY) -- without failing on them: whether
# they are safe is the approver's judgement.
set -euo pipefail
cd "$(dirname "$0")/.."

base="${1:?usage: migration-diff.sh BASE HEAD}"
head="${2:-HEAD}"
dir="internal/server/store/migrations"
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
output="${GITHUB_OUTPUT:-/dev/null}"

# An unknown base (first push, force push) compares against nothing: every
# migration counts as new, which errs towards asking for approval.
if ! git cat-file -e "${base}^{commit}" 2>/dev/null || [ "$base" = 0000000000000000000000000000000000000000 ]; then
  base="$(git hash-object -t tree /dev/null)"
fi

added=() modified=()
while IFS=$'\t' read -r status path rest; do
  case "$status" in
    A) added+=("$path") ;;
    *) modified+=("$status $path${rest:+ -> $rest}") ;;
  esac
done < <(git diff --name-status --no-renames "$base" "$head" -- "$dir" | grep '\.sql' || true)

risky='drop table|drop column|alter column .* type|set not null|truncate|delete from|update [a-z_]+ set|drop index|rename (column|to)|dssone:no-transaction'

{
  echo "## Database migrations in this deploy"
  echo
  if [ ${#added[@]} -eq 0 ] && [ ${#modified[@]} -eq 0 ]; then
    echo "None. This deploy does not change the schema."
  else
    echo "${#added[@]} new migration(s). They run before the new code starts; they are forward-only, and the rollback is the pre-deploy backup."
    echo
    for f in "${added[@]}"; do
      echo "### \`$(basename "$f")\`"
      # The file's own opening comment is its explanation.
      git show "$head:$f" | sed -n '1,/^[^-]/p' | grep '^--' | sed 's/^-- \{0,1\}/> /' | head -12
      flagged="$(git show "$head:$f" | grep -v '^\s*--' | grep -inE "$risky" || true)"
      if [ -n "$flagged" ]; then
        echo
        echo "**Look at these before approving:**"
        echo '```sql'
        echo "$flagged" | head -20
        echo '```'
      fi
      echo
    done
    if [ ${#modified[@]} -gt 0 ]; then
      echo "### Edited existing migrations -- not allowed"
      for m in "${modified[@]}"; do echo "- \`$m\`"; done
    fi
  fi
} >>"$summary"

if [ ${#added[@]} -gt 0 ] || [ ${#modified[@]} -gt 0 ]; then
  echo "changed=true" >>"$output"
else
  echo "changed=false" >>"$output"
fi

if [ ${#modified[@]} -gt 0 ]; then
  echo "migration-diff: an existing migration was edited, renamed or deleted; add a new migration instead" >&2
  exit 1
fi
