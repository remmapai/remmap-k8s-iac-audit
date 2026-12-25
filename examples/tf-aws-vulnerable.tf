resource "aws_security_group" "open_ssh" {
  name = "open-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "public_assets" {
  bucket = "public-assets-bucket"
  acl    = "public-read"
}

resource "aws_db_instance" "legacy_db" {
  identifier          = "legacy-db"
  storage_encrypted   = false
  publicly_accessible = true
  password            = "HardcodedDbPass99!"
}

resource "aws_iam_policy" "wildcard_admin" {
  name = "wildcard-admin"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_lb_listener" "http_plain" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "forward"
  }
}

resource "aws_eks_cluster" "open_eks" {
  name = "open-eks"
  vpc_config {
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

module "unpinned_net" {
  source = "git::https://github.com/example-org/tf-net.git"
}
