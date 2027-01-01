resource "aws_instance" "web" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "m5.2xlarge"

  tags = {
    owner = "finops-team"
    env   = "demo"
  }
}

resource "aws_s3_bucket" "data" {
  bucket = "stratox-demo-data-bucket"
  acl    = "private"

  tags = {
    owner = "finops-team"
    env   = "demo"
  }
}
