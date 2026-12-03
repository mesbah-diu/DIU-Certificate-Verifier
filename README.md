# Certificate Verifier — ranges and PDF reports

This version displays:
- `certificateVerifyMsg` (for example, "Document is Valid")
- All supplied fields inside `certificateVerifyInfo`
- The Base64 `photo` returned by the API
- A styled multi-page PDF report with a submission summary, per-certificate sections, photos, status badges, and page numbers

It accepts individual serials and inclusive ranges such as `5000-5050`. Ranges and single
serials can be mixed in one submission (`5000-5050, 6001, 6003`). By default a range may
cover up to 100 serials and a submission may contain up to 100 serials. Duplicate serials
are removed automatically.

## Install and run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python app.py
```

Browse to http://127.0.0.1:5000

Example serial: `1004234` · Example range: `5000-5050`

## API configuration

```bash
export CERTIFICATE_API_URL="https://apicertificateverify.diu.edu.bd/certificateVerify"
export CERTIFICATE_API_ORIGIN="https://erp.daffodilvarsity.edu.bd"
export API_TIMEOUT_SECONDS="15"
```

## Lookup limits

```bash
export MAX_SERIALS_PER_SUBMISSION="100"   # total serials expanded per submission
export MAX_RANGE_SPAN="100"               # maximum size of a single range
export VERIFY_WORKERS="5"                 # parallel API lookups (1-10)
```

Range parsing preserves leading zeros: `0001-0010` expands to `0001` ... `0010`.

The PDF keeps very long individual field values to 800 characters (shown with an ellipsis)
so a single record cannot break the page layout. The on-screen result always shows the full
returned value.

The parser supports the expanded response structure (`certificateVerifyMsg`, `certificateVerifyInfo`, and top-level `photo`) and the earlier flat response shape.

## Privacy and deployment

Only use records and API access you are authorized to access. The returned record contains personal information. Results are temporarily held in server memory and are not written to a database. The app binds to localhost by default. For access from other PCs, use a private SSH tunnel or deploy behind HTTPS and institutional authentication; do not expose the Flask development server directly to the internet.
