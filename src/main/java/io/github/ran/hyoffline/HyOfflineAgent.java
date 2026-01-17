package io.github.ran.hyoffline;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.instrument.UnmodifiableClassException;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.Opcodes;

public final class HyOfflineAgent {
    public static void premain(String args, Instrumentation inst) { install(inst); }
    public static void agentmain(String args, Instrumentation inst) { install(inst); }

    private static void install(Instrumentation inst) {
        var retransform = inst.isRetransformClassesSupported();
        inst.addTransformer(new OfflineBypassTransformer(), retransform);
        if (!retransform) return;
        for (var loadedClass : inst.getAllLoadedClasses()) {
            if (!"com.hypixel.hytale.server.core.io.handlers.InitialPacketHandler".equals(loadedClass.getName()) || !inst.isModifiableClass(loadedClass)) continue;
            try {
                inst.retransformClasses(loadedClass);
            } catch (UnmodifiableClassException _) { }
        }
    }

    private static final class OfflineBypassTransformer implements ClassFileTransformer {
        @Override
        public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined, ProtectionDomain domain, byte[] classfileBuffer) {
            if (!"com/hypixel/hytale/server/core/io/handlers/InitialPacketHandler".equals(className)) return null;
            try {
                var patch = patch(classfileBuffer, loader);
                if (patch != null) System.err.println("[HyOffline] Authentication check removed successfully!");
                return patch;
            } catch (Throwable t) {
                System.err.println("[HyOffline] Patch failed: " + t);
                return null;
            }
        }
    }

    private static byte[] patch(byte[] bytes, ClassLoader loader) {
        var classNode = new ClassNode();
        new ClassReader(bytes).accept(classNode, 0);
        for (var method : classNode.methods) {
            if (!"handle".equals(method.name) || !"(Lcom/hypixel/hytale/protocol/packets/connection/Connect;)V".equals(method.desc)) continue;
            boolean modified = stripOfflineBlock(method);
            int editorVar = findEditorFlagVar(method);
            if (editorVar >= 0) modified |= guardConnectAcceptWrite(method, editorVar);
            if (!modified) return null;
            var classWriter = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS) {
                @Override
                protected String getCommonSuperClass(String type1, String type2) {
                    return commonSuperClass(type1, type2, loader);
                }
            };
            classNode.accept(classWriter);
            return classWriter.toByteArray();
        }
        return null;
    }

    private static boolean stripOfflineBlock(MethodNode method) {
        var instructions = method.instructions;
        for (var instruction = instructions.getFirst(); instruction != null; instruction = instruction.getNext()) {
            if (!(instruction instanceof FieldInsnNode fieldInsn)) continue;
            if (isNotStaticField(fieldInsn, "com/hypixel/hytale/server/core/Options$AuthMode", "OFFLINE", "Lcom/hypixel/hytale/server/core/Options$AuthMode;")) continue;

            var previousInsn = prevReal(instruction.getPrevious());
            if (!(previousInsn instanceof VarInsnNode loadInsn) || loadInsn.getOpcode() != Opcodes.ALOAD) continue;

            var nextInsn = nextReal(instruction.getNext());
            if (!(nextInsn instanceof JumpInsnNode jumpInsn) || jumpInsn.getOpcode() != Opcodes.IF_ACMPNE) continue;

            for (var cursor = previousInsn; cursor != jumpInsn.label;) {
                var nextCursor = cursor.getNext();
                instructions.remove(cursor);
                cursor = nextCursor;
            }
            return true;
        }
        return false;
    }

    private static boolean isMeta(AbstractInsnNode n) {
        var t = n.getType();
        return t == AbstractInsnNode.FRAME || t == AbstractInsnNode.LINE || t == AbstractInsnNode.LABEL;
    }

    private static boolean isNotStaticField(FieldInsnNode fieldInsn, String owner, String name, String desc) {
        return fieldInsn.getOpcode() != Opcodes.GETSTATIC || !owner.equals(fieldInsn.owner) || !name.equals(fieldInsn.name) || !desc.equals(fieldInsn.desc);
    }

    private static int findEditorFlagVar(MethodNode method) {
        var instructions = method.instructions;
        for (var instruction = instructions.getFirst(); instruction != null; instruction = instruction.getNext()) {
            if (!(instruction instanceof FieldInsnNode fieldInsn)) continue;
            if (isNotStaticField(fieldInsn, "com/hypixel/hytale/protocol/packets/connection/ClientType", "Editor", "Lcom/hypixel/hytale/protocol/packets/connection/ClientType;")) continue;
            var scan = instruction.getNext();
            for (var steps = 0; scan != null && steps < 16; steps++, scan = scan.getNext()) {
                if (isMeta(scan)) continue;
                if (scan instanceof VarInsnNode v && v.getOpcode() == Opcodes.ISTORE) return v.var;
            }
            return -1;
        }
        return -1;
    }

    private static boolean guardConnectAcceptWrite(MethodNode method, int editorVar) {
        var instructions = method.instructions;
        for (var instruction = instructions.getFirst(); instruction != null; instruction = instruction.getNext()) {
            if (!(instruction instanceof TypeInsnNode typeInsn) || typeInsn.getOpcode() != Opcodes.NEW || !"com/hypixel/hytale/protocol/packets/auth/ConnectAccept".equals(typeInsn.desc)) continue;

            var baseLoad = prevReal(typeInsn.getPrevious());
            if (!(baseLoad instanceof VarInsnNode base) || base.getOpcode() != Opcodes.ALOAD || base.var != 0) continue;
            var guardJump = prevReal(baseLoad.getPrevious());
            if (guardJump instanceof JumpInsnNode j && j.getOpcode() == Opcodes.IFEQ) {
                var guardLoad = prevReal(guardJump.getPrevious());
                if (guardLoad instanceof VarInsnNode v && v.getOpcode() == Opcodes.ILOAD && v.var == editorVar) return false;
            }

            var dup = nextReal(typeInsn.getNext());
            var passwordLoad = nextReal(dup != null ? dup.getNext() : null);
            var init = nextReal(passwordLoad != null ? passwordLoad.getNext() : null);
            var write = nextReal(init != null ? init.getNext() : null);
            if (!(dup instanceof InsnNode d) || d.getOpcode() != Opcodes.DUP) continue;
            if (!(passwordLoad instanceof VarInsnNode pl) || pl.getOpcode() != Opcodes.ALOAD) continue;
            if (!(init instanceof MethodInsnNode mi)
                    || mi.getOpcode() != Opcodes.INVOKESPECIAL
                    || !"com/hypixel/hytale/protocol/packets/auth/ConnectAccept".equals(mi.owner)
                    || !"<init>".equals(mi.name)
                    || !"([B)V".equals(mi.desc)) continue;
            if (!(write instanceof MethodInsnNode mw)
                    || mw.getOpcode() != Opcodes.INVOKEVIRTUAL
                    || !"com/hypixel/hytale/server/core/io/handlers/InitialPacketHandler".equals(mw.owner)
                    || !"write".equals(mw.name)
                    || !"(Lcom/hypixel/hytale/protocol/Packet;)V".equals(mw.desc)) continue;

            var skip = immediateLabelAfter(write.getNext());
            if (skip == null) {
                skip = new LabelNode();
                instructions.insert(write, skip);
            }
            var guard = new InsnList();
            guard.add(new VarInsnNode(Opcodes.ILOAD, editorVar));
            guard.add(new JumpInsnNode(Opcodes.IFEQ, skip));
            instructions.insertBefore(baseLoad, guard);
            return true;
        }
        return false;
    }

    private static AbstractInsnNode prevReal(AbstractInsnNode node) {
        while (node != null && isMeta(node)) node = node.getPrevious();
        return node;
    }

    private static AbstractInsnNode nextReal(AbstractInsnNode node) {
        while (node != null && isMeta(node)) node = node.getNext();
        return node;
    }

    private static LabelNode immediateLabelAfter(AbstractInsnNode node) {
        while (node != null && (node.getType() == AbstractInsnNode.LINE || node.getType() == AbstractInsnNode.FRAME)) node = node.getNext();
        return node instanceof LabelNode label ? label : null;
    }

    private static String commonSuperClass(String type1, String type2, ClassLoader loader) {
        try {
            var cl = loader != null ? loader : HyOfflineAgent.class.getClassLoader();
            var c1 = Class.forName(type1.replace('/', '.'), false, cl);
            var c2 = Class.forName(type2.replace('/', '.'), false, cl);
            if (c1.isAssignableFrom(c2)) return type1;
            if (c2.isAssignableFrom(c1)) return type2;
            if (c1.isInterface() || c2.isInterface()) return "java/lang/Object";
            do { c1 = c1.getSuperclass(); } while (c1 != null && !c1.isAssignableFrom(c2));
            return c1 == null ? "java/lang/Object" : c1.getName().replace('.', '/');
        } catch (Throwable t) {
            return "java/lang/Object";
        }
    }
}
