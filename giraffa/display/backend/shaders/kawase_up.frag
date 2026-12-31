#version 450

layout(binding = 0) uniform sampler2D srcTex;

layout(push_constant) uniform KawasePC {
	vec2 texelSize;
	float offset;
	float pad;
} pc;

layout(location = 0) in vec2 vUV;
layout(location = 0) out vec4 outColor;

void main() {
	vec2 hp = pc.texelSize * (0.5 + pc.offset);
	vec4 sum = vec4(0.0);
	sum += texture(srcTex, vUV + vec2(-hp.x * 2.0, 0.0));
	sum += texture(srcTex, vUV + vec2(-hp.x,  hp.y)) * 2.0;
	sum += texture(srcTex, vUV + vec2( 0.0,   hp.y * 2.0));
	sum += texture(srcTex, vUV + vec2( hp.x,  hp.y)) * 2.0;
	sum += texture(srcTex, vUV + vec2( hp.x * 2.0, 0.0));
	sum += texture(srcTex, vUV + vec2( hp.x, -hp.y)) * 2.0;
	sum += texture(srcTex, vUV + vec2( 0.0,  -hp.y * 2.0));
	sum += texture(srcTex, vUV + vec2(-hp.x, -hp.y)) * 2.0;
	outColor = sum * (1.0 / 12.0);
}
