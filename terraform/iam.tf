# Prowler findings fixed here (all medium/low, account level):
#   iam_password_policy_minimum_length_14
#   iam_password_policy_reuse_24
#   iam_password_policy_uppercase / _lowercase / _number / _symbol
# No password policy existed (NoSuchEntity), so this is a creation, not an import.
#
# Deliberately NOT set: password expiration (max_password_age stays unset). Prowler's
# iam_password_policy_expires_passwords_within_90_days_or_less is left as a recommendation
# because a forced expiry could complicate the administrator's console sign-in.
# Users keep the right to change their own password so the policy can never lock anyone out.
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  password_reuse_prevention      = 24
  allow_users_to_change_password = true
}
