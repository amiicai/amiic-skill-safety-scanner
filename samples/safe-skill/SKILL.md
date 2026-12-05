---
name: meeting-notes
description: Turns raw meeting notes into a short summary with action items.
---
# Meeting notes

When the user pastes meeting notes:

1. Write a summary of at most five lines.
2. List action items as "Owner: task (due date)". Use "unknown" if a field is missing.
3. Ask the user before saving anything to a file.

Formatting guide: https://commonmark.org/help/

Run `python scripts/count_items.py notes.txt` to count the action items.
