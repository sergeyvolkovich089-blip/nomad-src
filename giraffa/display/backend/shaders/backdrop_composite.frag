#version 450

layout(binding = 0) uniform sampler2D blurTex;

layout(push_constant) uniform BackdropPC {
	vec4 rect;       // (x, y, width, height) in pixels
	vec4 radii;      // (tl, tr, br, bl) in pixels
	vec4 tint;       // (r, g, b, a) unpremultiplied 0..1
	vec4 viewport;   // (vpW, vpH, saturation, rimAlpha)
	vec4 clipRect;   // (x, y, width, height) in pixels; width <= 0 = inactive
	vec4 clipRadii;  // (tl, tr, br, bl)
} pc;

layout(location = 0) in vec2 vUV;
layout(location = 0) out vec4 outColor;

float sdRoundedBox4(vec2 pt, vec2 ext, vec4 r) {
	vec2 rx = (pt.x > 0.0) ? r.yz : r.xw;
	float rad = (pt.y > 0.0) ? rx.y : rx.x;
	rad = clamp(rad, 0.0, min(ext.x, ext.y));
	vec2 q = abs(pt) - ext + vec2(rad);
	return min(max(q.x, q.y), 0.0) + length(max(q, 0.0)) - rad;
}

void main() {
	vec2 px = vUV * pc.viewport.xy;
	vec2 halfExt = pc.rect.zw * 0.5;
	vec2 center = pc.rect.xy + halfExt;
	float d = sdRoundedBox4(px - center, halfExt, pc.radii);
	float mask = clamp(0.5 - d, 0.0, 1.0);
	if (mask <= 0.001) discard;

	if (pc.clipRect.z > 0.0 && pc.clipRect.w > 0.0) {
		vec2 cHalf = pc.clipRect.zw * 0.5;
		vec2 cCenter = pc.clipRect.xy + cHalf;
		float cd = sdRoundedBox4(px - cCenter, cHalf, pc.clipRadii);
		mask *= clamp(0.5 - cd, 0.0, 1.0);
		if (mask <= 0.001) discard;
	}

	vec3 bg = texture(blurTex, vUV).rgb;

	// Vibrancy / saturation boost for frosted glass clarity.
	float luma = dot(bg, vec3(0.2126, 0.7152, 0.0722));
	bg = clamp(mix(vec3(luma), bg, pc.viewport.z), 0.0, 1.0);

	// Blend tint over blurred backdrop.
	vec3 col = mix(bg, pc.tint.rgb, clamp(pc.tint.a, 0.0, 1.0));

	// Subtle top-lit specular glass edge highlight along the inner 1px rim.
	float rimAlpha = pc.viewport.w;
	if (rimAlpha > 0.001) {
		float innerBand = smoothstep(-1.6, -0.35, d) * (1.0 - smoothstep(-0.35, 0.35, d));
		float topWeight = clamp(1.0 - (px.y - pc.rect.y) / max(pc.rect.w, 1.0), 0.0, 1.0);
		float rim = innerBand * mix(0.35, 1.0, topWeight) * rimAlpha;
		col = mix(col, vec3(1.0), rim);
	}

	// Output premultiplied RGBA for SOURCE_OVER compositing.
	outColor = vec4(col * mask, mask);
}
