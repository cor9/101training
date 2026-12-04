# Dedicated backend: cost and no-cost options (as of 2026-12-04, from Supabase docs and your org settings)

## Your organization
- One organization: **Child Actor 101**, plan **Pro** (list_organizations returned no other organization; no free-plan org exists today).
- Existing projects: pages101-web, prep101, CA101directory (all in the Pro org; compute sizes not visible to me).

## Exact incremental cost of a 4th project in the Pro org
Source: Supabase "Manage Compute usage" and "About billing" docs.
- Pro plan fee ($25/month) is already paid and does not increase.
- Each project has its own dedicated Postgres server billed hourly. **Micro: $0.01344/hour, about $9.81 for a 730-hour month (Supabase quotes ~$10/month).** Small would be ~$15, but Micro is sufficient for this workload.
- The Pro plan includes $10/month of compute credits, which cover one Micro. With three projects already running at Micro or larger, those credits are already consumed, so **the 4th project is fully incremental: about $10/month (about $118/year)** if it runs Micro. If any existing project is a nano carried over from Free, the credit may not be fully used; I cannot see this.
- Usage quotas are pooled across the org (250 GB egress, 100 GB storage, 2M Edge Function invocations, 100k MAU). Expected usage for this system is a tiny fraction, so overage should be $0. Compute hours are not covered by any spend cap.
- No cost is incurred until a project is created. **Nothing has been created.**

## No-cost alternatives
1. **New Free-plan organization with one free project ($0).** Docs: "You are granted two free projects. The project limit applies across all organizations where you are an Owner or Administrator", and a Free org cannot mix with a Pro org, so this must be a separate organization. I cannot create organizations; you would create it in the dashboard (Organization > New). I cannot verify whether you already use 2 free-project slots elsewhere under other accounts. Trade-offs that matter for this use:
   - **Free projects can be paused after 7 days of low activity.** A paused project means verification shows "temporarily unavailable" until someone restores it. A scheduled health ping could keep it active but is a workaround, not a guarantee.
   - No downloadable backups, no support, 500 MB database, 500,000 Edge invocations/month, "compute subject to change".
   - Billing and members are separate from your Pro org (separate invites for any collaborator).
2. **Reuse an existing project** in a private schema ($0 incremental). Not recommended: shared auth users, API keys, backups and admin access with live apps that hold minors' data, and two of those projects currently have RLS-disabled tables (see the security report).
3. **Transfer an existing project** to a Free org to free compute credit: possible per docs ("Project Transfers") but it modifies a live project, so I will not do it without your approval.
4. **Local only** (current state): complete, tested, $0, but verification stays disabled.

## Recommendation
For a credential that agents will scan from QR codes, reliability matters more than $10/month: a dedicated Pro-org project (about $10/month) avoids the free-tier pause risk and keeps billing in one place. If you want strictly $0, option 1 is viable provided you accept the pause risk (and the "temporarily unavailable" state it produces). The code is identical either way.
