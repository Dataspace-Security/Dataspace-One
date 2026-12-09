The release build copies the agent MSI here (DataspaceOneAgent.msi) before
building dssone-setup, which embeds it: scripts/build-setup-exe.sh. Nothing
else belongs in this folder; the MSI is not committed.
