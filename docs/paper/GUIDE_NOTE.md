# CROSSWITNESS: note for my guide (draft of 12 Dec 2026)

**Paper:** "Mitigating Control-Plane Anti-Forensics in AWS and Azure by Measuring Evidence Loss and Preserving Evidence Before It Disappears". Target venue: IEEE Transactions on Dependable and Secure Computing (TDSC).

## Where the draft stands
- **Written and aligned with the code:** introduction, threat model, scenario catalogue (14 attack scenarios and 11 benign look-alikes), measurement protocol (RQ0), evidence dependency graph, TEDD (detection), VEPA (read-only preservation), ECAL (scoring), implementation, evaluation design and statistics, limitations, related work, ethics and conclusion. Full version 8 pages, condensed version 8 pages, plus a 2-page supplement with the VEPA proofs.
- **Built and tested:** the software (312 automated tests pass), 25 measurement runbooks and validated Terraform for isolated AWS and Azure test accounts. All 32 DOIs in the bibliography have been checked against OpenAlex.
- **Not done yet:** the measurement campaign in real AWS and Azure test accounts. Every result in the paper is marked **TBM** (to be measured), shown in red. No number in the draft is a measured result.

## What I would most like your view on
1. Is the main claim new and narrow enough? The claim is measuring what control-plane operations destroy, how long the evidence stays recoverable and what survives. The closest work is Dhooghe et al., DSN 2026, which assumes logs stay intact.
2. Is the measurement protocol sound: control runs, seven evidence states, and 39 trials per cell fixed in advance?
3. Is IEEE TDSC the right venue, or would IEEE Transactions on Cloud Computing fit better?
4. Running the campaign needs test accounts and some cloud spend. Can the department support this, and is written confirmation of authorisation (LEGAL_NOTES.md §3) or an ethics decision needed?
5. Would you like to be a co-author?

## Open items on my side
Author block and e-mail, the experiment pre-registration freeze, reading two Springer papers through the SRM library, a similarity check through SRMIST before submission, and rewriting the introduction and conclusion in my own words.

AI use is disclosed in the Acknowledgments, as IEEE requires.

Code and documents: github.com/Keshav-gehlot/crosswitness
