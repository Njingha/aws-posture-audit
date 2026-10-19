# Prowler finding fixed here: accessanalyzer_enabled (low, 17 regions).
# External access analyzer only (free). The paid unused-access analyzer is deliberately not used.
# Enabled in the two regions where the account has resources; the other 15 regions are a
# documented accepted risk (see docs/triage.md).
resource "aws_accessanalyzer_analyzer" "eu_west_3" {
  analyzer_name = "aws-posture-audit-analyzer"
  type          = "ACCOUNT"
}

resource "aws_accessanalyzer_analyzer" "us_east_1" {
  provider = aws.us_east_1

  analyzer_name = "aws-posture-audit-analyzer"
  type          = "ACCOUNT"
}
