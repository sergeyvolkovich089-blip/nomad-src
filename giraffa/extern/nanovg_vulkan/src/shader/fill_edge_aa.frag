#version 450

layout(std140, binding = 1) uniform frag {
	mat3 scissorMat;
	mat3 paintMat;
	vec4 innerCol;
	vec4 outerCol;
	vec2 scissorExt;
	vec2 scissorScale;
	vec2 extent;
	float radius;
	float feather;
	float strokeMult;
	float strokeThr;
	int texType;
	int type;
	mat3 clip1Mat;
	mat3 clip2Mat;
	vec4 clip1Radii;
	vec4 clip2Radii;
	vec2 clip1Ext;
	vec2 clip1Scale;
	vec2 clip2Ext;
	vec2 clip2Scale;
	vec4 shadowRadii;
};

layout(binding = 2) uniform sampler2D tex;
layout(location = 0) in vec2 ftcoord;
layout(location = 1) in vec2 fpos;
layout(location = 0) out vec4 outColor;

float sdroundrect(vec2 pt, vec2 ext, float rad) {
	vec2 ext2 = ext - vec2(rad, rad);
	vec2 d = abs(pt) - ext2;
	return min(max(d.x, d.y), 0.0) + length(max(d, 0.0)) - rad;
}

// Per-corner rounded box SDF: r = (top_left, top_right, bottom_right, bottom_left).
float sdRoundedBox4(vec2 pt, vec2 ext, vec4 r) {
	vec2 rx = (pt.x > 0.0) ? r.yz : r.xw;
	float rad = (pt.y > 0.0) ? rx.y : rx.x;
	rad = clamp(rad, 0.0, min(ext.x, ext.y));
	vec2 q = abs(pt) - ext + vec2(rad);
	return min(max(q.x, q.y), 0.0) + length(max(q, 0.0)) - rad;
}

// Fast smooth Gaussian erfc approximation for analytical SDF shadows.
float gaussianFalloff(float d, float blur) {
	float sigma = max(blur * 0.5, 0.5);
	float z = clamp(d / (1.41421356 * sigma), -8.0, 8.0);
	return 0.5 * (1.0 - tanh(1.196 * z));
}

float roundedClipMask(mat3 mat, vec2 ext, vec2 scScale, vec4 radii, vec2 p) {
	if (ext.x < 0.0 || ext.y < 0.0) return 1.0;
	vec2 lp = (mat * vec3(p, 1.0)).xy;
	float d = sdRoundedBox4(lp, ext, radii);
	float pxScale = max(0.5 * (scScale.x + scScale.y), 1e-4);
	return clamp(0.5 - d * pxScale, 0.0, 1.0);
}

// Scissoring (rectangular NanoVG scissor + up to 2 analytical rounded clips)
float scissorMask(vec2 p) {
	vec2 sc = (abs((scissorMat * vec3(p, 1.0)).xy) - scissorExt);
	sc = vec2(0.5, 0.5) - sc * scissorScale;
	float m = clamp(sc.x, 0.0, 1.0) * clamp(sc.y, 0.0, 1.0);
	m *= roundedClipMask(clip1Mat, clip1Ext, clip1Scale, clip1Radii, p);
	m *= roundedClipMask(clip2Mat, clip2Ext, clip2Scale, clip2Radii, p);
	return m;
}

// Stroke - from [0..1] to clipped pyramid, where the slope is 1px.
float strokeMask() {
	return min(1.0, (1.0 - abs(ftcoord.x * 2.0 - 1.0)) * strokeMult) * min(1.0, ftcoord.y);
}

void main(void) {
	vec4 result = vec4(0.0);
	float scissor = scissorMask(fpos);
	float strokeAlpha = strokeMask();
	if (strokeAlpha < strokeThr) discard;
	if (type == 0) {			// Gradient
		vec2 pt = (paintMat * vec3(fpos, 1.0)).xy;
		float d = clamp((sdroundrect(pt, extent, radius) + feather * 0.5) / feather, 0.0, 1.0);
		vec4 color = mix(innerCol, outerCol, d);
		color *= strokeAlpha * scissor;
		result = color;
	} else if (type == 1) {		// Image
		vec2 pt = (paintMat * vec3(fpos, 1.0)).xy / extent;
		vec4 color = texture(tex, pt);
		if (texType == 1) color = vec4(color.xyz * color.w, color.w);
		if (texType == 2) color = vec4(color.x);
		color *= innerCol;
		color *= strokeAlpha * scissor;
		result = color;
	} else if (type == 2) {		// Stencil fill
		result = vec4(1.0, 1.0, 1.0, 1.0);
	} else if (type == 3) {		// Textured tris
		vec4 color = texture(tex, ftcoord);
		if (texType == 1) color = vec4(color.xyz * color.w, color.w);
		if (texType == 2) color = vec4(color.x);
		color *= scissor;
		result = color * innerCol;
	} else if (type == 4) {		// Exterior Gaussian SDF box shadow
		vec2 pt = (paintMat * vec3(fpos, 1.0)).xy;
		float d = sdRoundedBox4(pt, extent, shadowRadii);
		float a = gaussianFalloff(d, feather);
		result = innerCol * (a * strokeAlpha * scissor);
	} else if (type == 5) {		// Inset Gaussian SDF box shadow
		vec2 pt = (paintMat * vec3(fpos, 1.0)).xy;
		float d = sdRoundedBox4(pt, extent, shadowRadii);
		float a = gaussianFalloff(-d, feather);
		result = innerCol * (a * strokeAlpha * scissor);
	}
	outColor = result;
}
