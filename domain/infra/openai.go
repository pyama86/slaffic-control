package infra

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/openai/openai-go"
	"github.com/openai/openai-go/azure"
	"github.com/openai/openai-go/option"
	"github.com/pyama86/slaffic-control/domain/model"
)

type OpenAI struct {
	client *openai.Client
}

func NewOpenAI() (*OpenAI, error) {
	if os.Getenv("OPENAI_API_KEY") == "" && os.Getenv("AZURE_OPENAI_KEY") == "" {
		return nil, nil
	}
	client, err := newOpenAIClient()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize OpenAI client: %w", err)
	}
	return &OpenAI{
		client: client,
	}, nil
}

func newOpenAIClient() (*openai.Client, error) {
	if os.Getenv("AZURE_OPENAI_ENDPOINT") != "" {
		return newAzureClient()
	}

	key := os.Getenv("OPENAI_API_KEY")
	if key == "" {
		return nil, fmt.Errorf("OPENAI_API_KEY is not set")
	}
	options := []option.RequestOption{
		option.WithAPIKey(os.Getenv("OPENAI_API_KEY")),
	}

	c := openai.NewClient(options...)
	return &c, nil
}

func newAzureClient() (*openai.Client, error) {
	key := os.Getenv("AZURE_OPENAI_KEY")
	if key == "" {
		return nil, fmt.Errorf("AZURE_OPENAI_KEY is not set")
	}
	var azureOpenAIEndpoint = os.Getenv("AZURE_OPENAI_ENDPOINT")

	var azureOpenAIAPIVersion = "2025-01-01-preview"

	if os.Getenv("AZURE_OPENAI_API_VERSION") != "" {
		azureOpenAIAPIVersion = os.Getenv("AZURE_OPENAI_API_VERSION")
	}

	c := openai.NewClient(
		azure.WithEndpoint(azureOpenAIEndpoint, azureOpenAIAPIVersion),
		azure.WithAPIKey(key),
	)
	return &c, nil
}

func (h *OpenAI) GenerateSummary(inquiries []model.InquiryConversation) (string, error) {
	prompt := fmt.Sprintf(`## 依頼内容
あなたに渡すコンテンツは私達のチームの直近の問い合わせと対応の履歴です。
内容は日付と、担当者と、問い合わせの内容と、Slackのスレッドのやりとりです。
チームで状況を把握するためのサマリを作ってください。

## 回答内容の指定
- 対応に時間がかかっている案件をピックアップする
  - 日本時間に変換したうえで、3日以上クローズされていない問い合わせを対象にしてください。
  - 担当者が誰なのかも明記してください
- 担当者の負担が高い状況であれば状況を説明する
  - 担当者が誰なのかも明記してください
- 一般的に対応が困難そうな内容であればその内容をピックアップする
  - 担当者が誰なのかも明記してください

## フォーマットの指定
*対応に時間がかかっている問い合わせ*
> {問い合わせの内容を羅列して、必要であればコメントしてください}

*担当者の負担が高い状況*
> {担当者の偏りがあれば、その内容を羅列して、必要であればコメントしてください}

*対応が困難そうな内容*
> {一般的に対応が困難そうな内容を羅列して、必要であればコメントしてください}

## 現在時刻
%s
## 問い合わせ内容
%s
`,
		timeNow().Format("2006-01-02 15:04:05"),
		inquiries,
	)

	return h.complete(prompt, openai.ChatCompletionNewParamsResponseFormatUnion{})
}

func (h *OpenAI) complete(prompt string, format openai.ChatCompletionNewParamsResponseFormatUnion) (string, error) {
	response, err := h.client.Chat.Completions.New(context.TODO(), openai.ChatCompletionNewParams{
		Messages: []openai.ChatCompletionMessageParamUnion{
			openai.UserMessage(prompt),
		},
		Model:          os.Getenv("OPENAI_MODEL"),
		ResponseFormat: format,
	})
	if err != nil {
		return "", fmt.Errorf("failed to call OpenAI API: %w", err)
	}
	if len(response.Choices) == 0 {
		return "", fmt.Errorf("OpenAI API returned no choices")
	}

	return response.Choices[0].Message.Content, nil
}

func (h *OpenAI) DetectUnresolved(inquiries []model.TraceTarget) ([]model.UnresolvedInquiry, error) {
	targets, err := json.Marshal(inquiries)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal inquiries: %w", err)
	}

	prompt := fmt.Sprintf(`## 依頼内容
あなたに渡すコンテンツは、チームが「完了」としてクローズした問い合わせの一覧です。
各問い合わせには id、担当者、問い合わせの内容、Slackのスレッドのやりとりが含まれます。
スレッドの user_name は Slack のユーザーIDです。inquirer_id が問い合わせ者、assingnee_id が担当者のIDです。
スレッドのやりとりを読み、実際には完了していなさそうな問い合わせだけを選んでください。

## 判定の観点
- 最後の発言が問い合わせ者の追加の質問や未回答の質問で終わっている
- 「確認します」「後で対応します」などの発言で止まっており、その後の対応が見られない
- 解決の合意、感謝、クローズを示す発言がない
上記に該当しない問い合わせは返さないでください。

## 出力形式
JSONオブジェクトのみを返してください。該当がなければ items は空配列にしてください。
reason は日本語で1〜2文で簡潔に書いてください。
{"items": [{"id": "問い合わせのid", "reason": "未解決と判断した理由"}]}

## 問い合わせ内容
%s
`, targets)

	content, err := h.complete(prompt, openai.ChatCompletionNewParamsResponseFormatUnion{
		OfJSONObject: &openai.ResponseFormatJSONObjectParam{},
	})
	if err != nil {
		return nil, err
	}

	var result struct {
		Items []model.UnresolvedInquiry `json:"items"`
	}
	if err := json.Unmarshal([]byte(content), &result); err != nil {
		return nil, fmt.Errorf("failed to parse OpenAI response: %w", err)
	}
	return result.Items, nil
}
