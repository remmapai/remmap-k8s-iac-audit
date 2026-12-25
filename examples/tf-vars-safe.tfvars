environment = "production"
region      = "us-east-1"
instance_type = "t3.medium"
allowed_cidrs = ["10.0.0.0/8", "192.168.0.0/16"]
password_length = 32
kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/1234abcd"
