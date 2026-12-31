resource "aws_instance" "web" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "m5.2xlarge"
}

resource "aws_s3_bucket" "data" {
  bucket = "stratox-demo-data-bucket"
  acl    = "public-read"
}
