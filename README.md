# Harbor - personal security for Windows
## Publish a download link for users
1. Push this folder to a GitHub repo (public, so anyone can download).
2. Release a version:  git tag v0.2.0   then   git push origin v0.2.0
3. GitHub builds the installer (~10-15 min) and attaches Harbor_x.y.z_x64-setup.exe to
   https://github.com/<you>/<repo>/releases/latest   <- share this link.
Test build without a release: Actions > Build Harbor installer > Run workflow > download the artifact.
Users just run the .exe (no admin needed to install). Unsigned apps show a Windows SmartScreen warning
(More info > Run anyway); a code-signing certificate removes it.
