# Publishing `mcp-doctor-cli` to PyPI via Trusted Publishing (OIDC)

`mcp-doctor` on PyPI is already claimed by another project; this package ships as **`mcp-doctor-cli`** while keeping the CLI binary command **`mcp-doctor`**.

## One-time 3-step setup
1. Sign in at <https://pypi.org/manage/account/publishing/> and add a **Pending Publisher**:
   - **PyPI Project Name**: `mcp-doctor-cli`
   - **Owner**: `thanhhang542003`
   - **Repository name**: `mcp-doctor`
   - **Workflow name**: `publish-pypi.yml`
   - **Environment name**: `pypi`
2. Ensure `.github/workflows/publish-pypi.yml` is present on `main` (uses `pypa/gh-action-pypi-publish@release/v1` with `id-token: write`).
3. Create and push tag `v1.0.0` (or trigger `workflow_dispatch`) to publish `mcp-doctor-cli` automatically with zero stored API tokens.
