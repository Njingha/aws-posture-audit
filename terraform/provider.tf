provider "aws" {
  region = "eu-west-3"

  default_tags {
    tags = {
      project = "aws-posture-audit"
      owner   = "kenny"
    }
  }
}
