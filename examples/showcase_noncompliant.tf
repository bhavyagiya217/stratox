provider "aws" {
  region = "eu-west-3"
}

resource "aws_db_instance" "analytics" {
  instance_class      = "db.r5.large"
  allocated_storage   = 200
  multi_az            = true
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_ebs_volume" "logs" {
  type = "gp3"
  size = 100
}

resource "aws_security_group" "open_ssh" {
  name = "showcase-open-ssh"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
