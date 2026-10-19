# Prowler findings fixed here (2 regions each: eu-west-3, us-east-1):
#   ec2_networkacl_allow_ingress_any_port (high)
#   ec2_networkacl_allow_ingress_tcp_port_22 (medium)
#   ec2_networkacl_allow_ingress_tcp_port_3389 (medium)
# The default NACL of the default VPC allowed all inbound traffic from 0.0.0.0/0 (rule 100).
# aws_default_network_acl adopts the existing default NACL instead of creating one.
# Inbound is now limited to traffic from inside the VPC; outbound stays open.
#
# Consequence to keep in mind: NACLs are stateless, so a future instance placed in a default
# VPC subnet would not receive replies from the Internet. Real workloads belong in a
# dedicated VPC, not in the default one.
#
# No instance or network interface exists in either region (checked before applying), so
# nothing depends on the old rule.

data "aws_vpc" "default_eu_west_3" {
  default = true
}

data "aws_network_acls" "default_eu_west_3" {
  vpc_id = data.aws_vpc.default_eu_west_3.id

  filter {
    name   = "default"
    values = ["true"]
  }
}

resource "aws_default_network_acl" "eu_west_3" {
  default_network_acl_id = one(data.aws_network_acls.default_eu_west_3.ids)

  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = data.aws_vpc.default_eu_west_3.cidr_block
  }

  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = "0.0.0.0/0"
  }

  # Keep the existing subnet associations untouched.
  lifecycle {
    ignore_changes = [subnet_ids]
  }
}

data "aws_vpc" "default_us_east_1" {
  provider = aws.us_east_1

  default = true
}

data "aws_network_acls" "default_us_east_1" {
  provider = aws.us_east_1

  vpc_id = data.aws_vpc.default_us_east_1.id

  filter {
    name   = "default"
    values = ["true"]
  }
}

resource "aws_default_network_acl" "us_east_1" {
  provider = aws.us_east_1

  default_network_acl_id = one(data.aws_network_acls.default_us_east_1.ids)

  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = data.aws_vpc.default_us_east_1.cidr_block
  }

  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = "0.0.0.0/0"
  }

  # Keep the existing subnet associations untouched.
  lifecycle {
    ignore_changes = [subnet_ids]
  }
}
