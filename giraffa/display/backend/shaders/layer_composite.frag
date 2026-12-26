#version 450

layout(binding = 0) uniform sampler2D layerTex;

layout(push_constant) uniform LayerPC {
	vec4 clipRect;   // (x, y, width, height) in pixels; width <= 0 = full viewport
	vec4 clipRadii;  // (tl, tr, br, bl)
	vec4 params;     // (vpW, vpH, opacity, pad)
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
	float mask = pc.params.z;
	if (pc.clipRect.z > 0.0 && pc.clipRect.w > 0.0) {
		vec2 px = vUV * pc.params.xy;
		vec2 halfExt = pc.clipRect.zw * 0.5;
		vec2 center = pc.clipRect.xy + halfExt;
		float d = sdRoundedBox4(px - center, halfExt, pc.clipRadii);
		mask *= clamp(0.5 - d, 0.0, 1.0);
	}
	if (mask <= 0.0005) discard;

	// layerTex already contains premultiplied RGBA from NanoVG / compositor.
	vec4 src = texture(layerTex, vUV);
	outColor = src * mask;
}
