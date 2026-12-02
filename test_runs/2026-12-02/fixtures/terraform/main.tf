
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "public" {
  vpc_id     = "aws_vpc.main.id"
  cidr_block = "10.0.1.0/24"
}
resource "aws_instance" "web_server" {
  ami           = "ami-12345"
  instance_type = "t3.micro"
  subnet_id     = "aws_subnet.public.id"
}
resource "aws_lambda_function" "processor" {
  function_name = "my-processor"
  runtime       = "python3.11"
}
resource "aws_rds_instance" "primary_db" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
}
resource "aws_iam_user" "deploy_user" { name = "deploy" }
