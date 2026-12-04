# Future CA101 Graduate Studio: architecture notes (NOT built yet)

Goal: enter a graduate once (details + headshot) and generate the whole graduation package. This document records how the credential system is already shaped for that, and what a future build adds. Nothing here is implemented.

## Package contents (from the brief) and where each piece comes from
| # | Output | Source of truth |
|---|---|---|
| 1 | Personalized graduation certificate PDF | graduate record + approved certificate template + signature |
| 2 | Industry credential letter PDF | graduate record + approved letter template |
| 3 | Official graduate seal | `assets/ca101-certified-graduate-seal.svg` (unchanged) |
| 4 | Social announcement PNG | graduate record + headshot + approved design |
| 5 | Résumé + credential guide PDF | graduate record + résumé row from `/graduate` |
| 6 | Coaching invitation PDF | graduate record + approved copy |
| 7 | Suggested social caption | template text, no AI-generated claims |
| 8 | Graduation email | template text |
| 9 | Verification link + QR | `admin-api` actions `get_link` (QR is rendered locally) |
| 10 | ZIP of everything | assembled client-side or by a Studio function |

## Decisions already made so Studio can plug in
- **One record per graduate** (`ca101_grad.graduates`) is the single source of truth. Studio reads the same row; it never keeps a second copy of a student. `headshot_path` already exists (nullable, never exposed by verification).
- **Privacy flags travel with the record**: `public_display_authorized`, `is_minor`, `guardian_authorization_documented`. Studio must refuse to put a minor's name on any public-facing output (social PNG, caption) unless the same flags allow it. Generation should call a database function, not re-implement the rule.
- **Action-based admin API**: `admin-api` is a JSON action dispatcher (`list`, `get`, `issue`, `get_link`, ...). Studio adds actions (e.g. `studio_assets`, `studio_generate`) behind the same JWT + `ca101_grad.admins` check, and a separate DB role/functions for any new tables, following the `ca101_admin_api` pattern.
- **Verification link is retrievable** (AES-GCM encrypted token), so Studio can embed the link and QR in letters/certificates at any time without reissuing.
- **Audit log is extensible**: add actions (`package_generated`, `asset_uploaded`) to the `credential_events` check constraint in a new migration; the hash chain continues unchanged.
- **Approved designs are preserved**: certificate, letter, seal, logo, signature and social design should be stored as versioned, read-only template files in the repo (e.g. `studio/templates/v1/`) and rendered, never regenerated or redrawn. Template files are inputs; Studio only fills named fields.

## What a Studio build would add (separate migration + functions)
1. **Private Storage bucket** `graduate-headshots` (not public; no public URLs; signed URLs only; admin-only RLS via `ca101_grad.admins`). Upload via an admin function that validates type/size and strips EXIF.
2. **`graduate_assets` table** (graduate_id, kind, storage_path, template_version, generated_at, generated_by) for generated outputs and an audit trail of what was created when.
3. **Rendering**: PDFs/PNGs rendered in the admin browser (canvas / pdf-lib, no third-party upload of student data) or by an Edge Function; ZIP assembled client-side (e.g. fflate) so headshots never transit third parties.
4. **Publication guardrail**: nothing generated is published automatically; the admin downloads and posts manually. Minors' headshots remain private unless separate documented authorization is added as a new field.

## Things deliberately not done now
No headshot upload, no template rendering, no storage bucket, no new tables. The only forward-looking element in the schema is the nullable `headshot_path` column.
