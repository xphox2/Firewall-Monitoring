package tracing

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// instrumentationName labels the spans this package emits.
const instrumentationName = "firewall-mon/internal/tracing"

// GinMiddleware returns a gin middleware that opens a server span per request,
// extracting any inbound W3C trace context (so a probe→api call continues the
// probe's trace) and putting the span on the request context so downstream
// handlers and the slog access log inherit the trace/span IDs. Hand-rolled on
// the otel API rather than pulling the otelgin contrib module, which would force
// a gin minor-version upgrade. Returns a pass-through when tracing is disabled.
func GinMiddleware(serviceName string) gin.HandlerFunc {
	if !Enabled() {
		return func(c *gin.Context) { c.Next() }
	}
	tracer := otel.Tracer(instrumentationName)
	prop := otel.GetTextMapPropagator()
	return func(c *gin.Context) {
		ctx := prop.Extract(c.Request.Context(), propagation.HeaderCarrier(c.Request.Header))

		// Use the route template (e.g. /api/devices/:id) as the span name so
		// cardinality stays bounded; fall back to the method for unmatched routes.
		name := c.FullPath()
		if name == "" {
			name = c.Request.Method
		}

		ctx, span := tracer.Start(ctx, name,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("http.method", c.Request.Method),
				attribute.String("http.route", c.FullPath()),
				attribute.String("http.target", c.Request.URL.Path),
			),
		)
		defer span.End()

		c.Request = c.Request.WithContext(ctx)
		c.Next()

		status := c.Writer.Status()
		span.SetAttributes(attribute.Int("http.status_code", status))
		if status >= 500 {
			span.SetStatus(codes.Error, http.StatusText(status))
		}
	}
}
