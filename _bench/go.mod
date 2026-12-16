module github.com/go-llmflow/aws/_bench

go 1.27.1

require (
	github.com/aws/aws-sdk-go-v2 v1.51.0
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.8.0
	github.com/go-llmflow/aws v0.1.2
)

require github.com/aws/smithy-go v1.31.0 // indirect

replace github.com/go-llmflow/aws => ../
