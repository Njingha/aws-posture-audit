provider "aws" {
  region = "eu-west-3"

  default_tags {
    tags = {
      project = "aws-posture-audit"
      owner   = "kenny"
    }
  }
}

# Second region where the account has resources (default VPC), used for regional controls.
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"

  default_tags {
    tags = {
      project = "aws-posture-audit"
      owner   = "kenny"
    }
  }
}
